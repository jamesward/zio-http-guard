package com.jamesward.zio_http_guard.guard

import nl.vroste.rezilience.Bulkhead
import zio.*
import zio.concurrent.ConcurrentMap
import zio.http.*

/**
 * The periodic `guard_stats` log line, for spotting floods:
 *
 *   - `requests`, `distinct_clients`, `top_clients`, `top_networks` (`/16`):
 *     one heavy hitter shows up in `top_clients`; a swarm as many clients
 *     with ~1 request each, often concentrated in a few networks.
 *   - `top_keys`: keys (default: paths) by distinct clients; a swarm fans
 *     the same key out to many clients.
 *   - `tiers`, `reasons`: verdict counts; `blocked`, `shed`: what was acted on.
 *   - per-bulkhead `in_flight/queued`, and `flagged` clients.
 *
 * Counters cover one interval and are reset after each report. At most
 * [[GuardStats.maxTracked]] distinct clients and [[GuardStats.maxTrackedKeys]]
 * distinct keys are counted per interval, so a flood can't grow them without bound.
 */
final case class GuardStats(
  statsKey: Request => Option[String],
  byClient: ConcurrentMap[ClientIp, Long],
  clientsByKey: ConcurrentMap[String, Set[ClientIp]],
  tracked: Ref[Int],
  trackedKeys: Ref[Int],
  tiers: Ref[Map[Tier, Long]],
  reasons: Ref[Map[Reason, Long]],
  blockedCount: Ref[Long],
  shedCounts: Ref[Map[PoolName, Long]],
  bulkheads: Map[PoolName, Bulkhead],
  flaggedCount: UIO[Int],
):
  import GuardStats.*

  private def bump[K](ref: Ref[Map[K, Long]], key: K): UIO[Unit] =
    ref.update(m => m.updated(key, m.getOrElse(key, 0L) + 1))

  private def count(request: Request, client: ClientIp): UIO[Unit] =
    for
      prior <- byClient.putIfAbsent(client, 0L)
      _     <- tracked.update(_ + 1).when(prior.isEmpty)
      _     <- byClient.compute(client, (_, n) => Some(n.getOrElse(0L) + 1))
      _     <- ZIO.foreachDiscard(statsKey(request)): key =>
                 trackKey(key, client)
    yield ()

  /** Counts at most [[GuardStats.maxTrackedKeys]] distinct keys per interval: the key is client-chosen (the path). */
  private def trackKey(key: String, client: ClientIp): UIO[Unit] =
    clientsByKey.get(key).flatMap:
      case Some(_) => clientsByKey.compute(key, (_, clients) => Some(clients.getOrElse(Set.empty) + client)).unit
      case None =>
        trackedKeys.modify(n => if n < maxTrackedKeys then (true, n + 1) else (false, n)).flatMap: admitted =>
          clientsByKey.compute(key, (_, clients) => Some(clients.getOrElse(Set.empty) + client)).when(admitted).unit

  def record(request: Request, client: ClientIp, verdict: Option[Verdict]): UIO[Unit] =
    for
      size <- tracked.get
      _    <- count(request, client).when(size < maxTracked)
      _    <- bump(tiers, verdict.fold(Tier.Regular)(_.tier))
      _    <- ZIO.foreachDiscard(verdict)(v => bump(reasons, v.reason))
    yield ()

  val blocked: UIO[Unit] = blockedCount.update(_ + 1)
  def shed(pool: PoolName): UIO[Unit] = bump(shedCounts, pool)

  private def drain[K, V](map: ConcurrentMap[K, V]): UIO[Chunk[(K, V)]] =
    map.toChunk.flatMap(entries => ZIO.foreachDiscard(entries)((key, _) => map.remove(key)).as(entries))

  private def top[K](counts: Iterable[(K, Long)])(render: K => String): String =
    counts.toSeq.sortBy(-_._2).take(topN).map((key, n) => s"${render(key)}=$n").mkString(",")

  val report: UIO[Unit] =
    for
      _        <- tracked.set(0)
      _        <- trackedKeys.set(0)
      clients  <- drain(byClient)
      keys     <- drain(clientsByKey)
      tierN    <- tiers.getAndSet(Map.empty)
      reasonN  <- reasons.getAndSet(Map.empty)
      blockedN <- blockedCount.getAndSet(0L)
      shedN    <- shedCounts.getAndSet(Map.empty)
      pools    <- ZIO.foreach(bulkheads.toList.sortBy(_._1))((name, b) => b.metrics.map(m => s"${name.value}=${m.inFlight}/${m.inQueue}"))
      flagged  <- flaggedCount
      networks  = clients.groupMapReduce((ip, _) => Network.of(ip))(_._2)(_ + _)
      swarmed   = keys.map((key, cs) => key -> cs.size.toLong).filter(_._2 > 1)
      _        <- ZIO.logInfo(
                    s"guard_stats requests=${clients.map(_._2).sum} distinct_clients=${clients.size} " +
                    s"top_clients=${top(clients)(_.value)} top_networks=${top(networks)(_.value)} top_keys=${top(swarmed)(identity)} " +
                    s"tiers=${Tier.values.map(t => s"$t=${tierN.getOrElse(t, 0L)}").mkString(",")} " +
                    s"reasons=${reasonN.toSeq.sortBy(_._1).map((r, n) => s"${r.value}=$n").mkString(",")} " +
                    s"blocked=$blockedN shed=${shedN.toSeq.sortBy(_._1).map((p, n) => s"${p.value}=$n").mkString(",")} " +
                    s"bulkheads=${pools.mkString(",")} flagged=$flagged"
                  )
    yield ()

object GuardStats:
  private val topN = 10
  val maxTracked: Int = 100_000
  val maxTrackedKeys: Int = 10_000

  def make(statsKey: Request => Option[String], bulkheads: Map[PoolName, Bulkhead], flaggedCount: UIO[Int]): UIO[GuardStats] =
    for
      byClient     <- ConcurrentMap.empty[ClientIp, Long]
      clientsByKey <- ConcurrentMap.empty[String, Set[ClientIp]]
      tracked      <- Ref.make(0)
      trackedKeys  <- Ref.make(0)
      tiers        <- Ref.make(Map.empty[Tier, Long])
      reasons      <- Ref.make(Map.empty[Reason, Long])
      blockedCount <- Ref.make(0L)
      shedCounts   <- Ref.make(Map.empty[PoolName, Long])
    yield GuardStats(statsKey, byClient, clientsByKey, tracked, trackedKeys, tiers, reasons, blockedCount, shedCounts, bulkheads, flaggedCount)
