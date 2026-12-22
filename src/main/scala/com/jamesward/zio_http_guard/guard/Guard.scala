package com.jamesward.zio_http_guard.guard

import nl.vroste.rezilience.Bulkhead
import zio.*
import zio.concurrent.ConcurrentMap
import zio.http.*

import java.time.Instant

/**
 * Runs every enabled [[Detector]] on each request, takes the highest
 * [[Tier]] any of them returns, and applies the [[Action]] for that tier.
 * A client with a [[Tier.Confirmed]] verdict stays Confirmed (`flagged`)
 * for `flagFor`, unless the verdict is a rate limit ([[Verdict.flag]] false).
 *
 * The consuming app owns the detectors and their keys, plus `actionFor`
 * overrides (e.g. bulkhead only expensive routes); [[GuardConfig]]
 * (environment variables) owns thresholds, the tier→action table, the mode
 * and disabled detectors. Handling a new kind of flood means changing one of
 * those, not this library.
 *
 * Every request's log lines carry `client_ip` and `guard_tier` (plus
 * `guard_reason` when a detector fired); blocked requests never reach the
 * request logger, so each gets a `guard_blocked` line.
 */
final case class Guard(
  config: GuardConfig,
  detectors: Chunk[Detector],
  bulkheads: Map[PoolName, Bulkhead],
  actionFor: (Tier, Request) => Option[Action],
  flagged: ConcurrentMap[ClientIp, Instant],
  flaggedSize: Ref[Int],
  stats: GuardStats,
):
  private val enabled = detectors.filterNot(d => config.disabledDetectors.contains(d.name))

  private def flaggedVerdict(client: ClientIp, now: Instant): UIO[Option[Verdict]] =
    flagged.get(client).map(_.filter(isRecent(_, now, config.flagFor)).map(_ => Verdict(Tier.Confirmed, Reason.Flagged)))

  private def flag(client: ClientIp, now: Instant): UIO[Unit] =
    flaggedSize.get.flatMap: size =>
      flagged.put(client, now).flatMap(prior => flaggedSize.update(_ + 1).when(prior.isEmpty)).when(size < config.maxFlagged).unit

  /** The request's verdict, recording it in the detectors' state, the flags and the stats. */
  def judge(request: Request, client: ClientIp): UIO[Option[Verdict]] =
    for
      now      <- Clock.instant
      checked  <- ZIO.foreach(enabled)(_.check(request, client))
      verdicts  = checked.flatten
      previous <- flaggedVerdict(client, now)
      verdict   = (verdicts ++ previous).maxByOption(_.tier)
      _        <- flag(client, now).when(verdicts.exists(v => v.tier == Tier.Confirmed && v.flag))
      _        <- stats.record(request, client, verdict)
    yield verdict

  private def blockResponse(request: Request, verdict: Option[Verdict]): UIO[Response] =
    val reason = verdict.map(v => s" reason=${v.reason.value}")
    val ua     = request.headers.get(Header.UserAgent.name).map(ua => s" user-agent=$ua")
    stats.blocked *>
      ZIO.logInfo(s"guard_blocked url=${request.path.encode}${reason.mkString}${ua.mkString}")
        .as(verdict.flatMap(_.response).getOrElse(config.blockResponse.response))

  private def act[R](action: Action, request: Request, verdict: Option[Verdict], handle: ZIO[R, Response, Response]): ZIO[R, Response, Response] =
    action match
      case Action.Pass  => handle
      case Action.Block => blockResponse(request, verdict).flip
      case Action.Bulkhead(pool) =>
        // `Guard.make` checks every configured pool exists; an `actionFor` override may name one that doesn't.
        bulkheads.get(pool).fold(ZIO.logWarning(s"guard: undefined bulkhead ${pool.value}; passing") *> handle): bulkhead =>
          bulkhead(handle).catchAll(_.fold(stats.shed(pool) *> ZIO.fail(GuardConfig.shedResponse), ZIO.fail(_)))

  /** Applies the guard to one request; `handle` runs the request (unless the guard blocks it). */
  def apply[R](request: Request, handle: ZIO[R, Response, Response]): ZIO[R, Response, Response] =
    (config.mode, ClientId.forwardedFor(config.trustedHops)(request)) match
      case (GuardConfig.Mode.Off, _) | (_, None) => handle
      case (_, Some(client))                     => guarded(request, client, handle)

  private def guarded[R](request: Request, client: ClientIp, handle: ZIO[R, Response, Response]): ZIO[R, Response, Response] =
    judge(request, client).flatMap: verdict =>
      val tier = verdict.fold(Tier.Regular)(_.tier)
      val action = config.mode match
        case GuardConfig.Mode.Observe => Action.Pass
        case _                        => actionFor(tier, request).getOrElse(config.action(tier))
      val annotations = LogAnnotation("guard_tier", tier.toString) :: verdict.map(v => LogAnnotation("guard_reason", v.reason.value)).toList
      ZIO.logAnnotate(LogAnnotation("client_ip", client.value), annotations*)(act(action, request, verdict, handle))

  /**
   * The guard as zio-http middleware. Apply it outside the request logger so
   * the logger's lines carry the guard's annotations. (zio-http's
   * `HandlerAspect` can't hold a bulkhead slot across the handler, so this
   * implements `Middleware` directly.)
   */
  val middleware: Middleware[Any] =
    new Middleware[Any]:
      def apply[Env1, Err](routes: Routes[Env1, Err]): Routes[Env1, Err] =
        Guard.withUnmatched(routes).transform[Env1]: handler =>
          Handler.scoped[Env1]:
            Handler.fromFunctionZIO[Request](request => Guard.this(request, handler(request)))

object Guard:

  /**
   * `routes` plus a 404 for every path they don't serve, so the guard judges those requests too. A
   * running server never runs a middleware's unmatched-path handler: zio-http's `NettyDriver.addApp`
   * serves `oldApp ++ newApp`, which keeps the server's own (empty) routes' handler. Without this, a
   * probe of a path no route serves (`/.env`) got the server's plain 404, unjudged and unflagged.
   * (`Routes.runZIO` does run the middleware's, which is why only a test against a server shows it.)
   * The app's own routes come after it, so its catch-all routes (`RoutePattern.any`,
   * `Method.ANY / trailing`) still serve their paths.
   */
  private[guard] def withUnmatched[Env, Err](routes: Routes[Env, Err]): Routes[Env, Err] =
    // first, so that an app's own catch-all (a relay, a 404 page) wins: of two routes for the same
    // pattern, `++` keeps the later one (0.4.1 put this last and replaced them)
    Routes(RoutePattern.any -> Handler.notFound) ++ routes

  /**
   * Like [[Guard.middleware]], but takes the guard from the environment, so
   * routes can stay a `val` with `Guard` in their environment and the guard
   * is provided as a layer alongside everything else.
   */
  val fromEnvironment: Middleware[Guard] =
    new Middleware[Guard]:
      def apply[Env1 <: Guard, Err](routes: Routes[Env1, Err]): Routes[Env1, Err] =
        Guard.withUnmatched(routes).transform[Env1]: handler =>
          Handler.scoped[Env1]:
            Handler.fromFunctionZIO[Request](request => ZIO.serviceWithZIO[Guard](_(request, handler(request))))

  /**
   * Builds a guard from `config`, starting its bulkheads, the flag sweeper
   * and the `guard_stats` reporter in the scope.
   *
   * @param actionFor per-request override of the tier→action table, e.g.
   *                  `case (Tier.Regular, req) if expensive(req) => Some(Action.Bulkhead(regular))`.
   * @param statsKey  what `guard_stats` ranks by distinct clients (default: the path).
   */
  def make(
    config: GuardConfig,
    detectors: Chunk[Detector],
    actionFor: (Tier, Request) => Option[Action] = (_, _) => None,
    statsKey: Request => Option[String] = request => Some(request.path.encode),
  ): ZIO[Scope, Config.Error, Guard] =
    val used    = config.actions.values.collect { case Action.Bulkhead(pool) => pool }.toSet
    val missing = used -- config.bulkheads.keySet
    for
      _         <- ZIO.fail(Config.Error.InvalidData(Chunk.empty, s"actions use undefined bulkheads: ${missing.map(_.value).mkString(",")}")).when(missing.nonEmpty)
      bulkheads <- ZIO.foreach(config.bulkheads)((name, pool) => Bulkhead.make(pool.inFlight, pool.queued).map(name -> _))
      flagged   <- ConcurrentMap.empty[ClientIp, Instant]
      size      <- Ref.make(0)
      // The sweeper recounts too, so `size` (which caps the map) stays exact.
      sweep      = Clock.instant.flatMap(now => flagged.removeIf((_, at) => !isRecent(at, now, config.flagFor))) *>
                     flagged.toChunk.flatMap(entries => size.set(entries.size))
      _         <- sweep.repeat(Schedule.spaced(1.minute)).forkScoped
      stats     <- GuardStats.make(statsKey, bulkheads, size.get)
      _         <- stats.report.repeat(Schedule.spaced(config.statsInterval)).delay(config.statsInterval).forkScoped
      _         <- ZIO.logInfo(
                     s"guard_started mode=${config.mode} detectors=${detectors.map(_.name.value).mkString(",")} " +
                     s"disabled=${config.disabledDetectors.map(_.value).mkString(",")}"
                   )
    yield Guard(config, detectors, bulkheads, actionFor, flagged, size, stats)
