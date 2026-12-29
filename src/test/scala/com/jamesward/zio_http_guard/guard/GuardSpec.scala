package com.jamesward.zio_http_guard.guard

import zio.*
import zio.http.*
import zio.test.*

object GuardSpec extends ZIOSpecDefault:

  private given CanEqual[Status, Status] = CanEqual.derived
  private given CanEqual[Duration, Duration] = CanEqual.derived

  private def reasonOf(detector: Detector, request: Request): UIO[Option[Reason]] =
    detector.check(request, ClientIp("1.1.1.1")).map(_.map(_.reason))

  private def text(routes: Routes[Any, Response], request: Request): ZIO[Scope, Throwable, String] =
    routes.runZIO(request).flatMap(_.body.asString)

  private def text(fiber: Fiber[Nothing, Response]): Task[String] =
    fiber.join.flatMap(_.body.asString)

  private def fired(swarm: Detector, ip: String): UIO[Boolean] =
    swarm.check(get("/listfiles/x/1", ip), ClientIp(ip)).map(_.isDefined)

  private def verdictFor(detector: Detector, path: String, ip: String): UIO[Option[Verdict]] =
    detector.check(get(path, ip), ClientIp(ip))

  private def hints(headers: (String, String)*): UIO[Option[Reason]] =
    reasonOf(ClientHints.detector, get("/", "1.1.1.1", headers*))

  private def get(path: String, ip: String, headers: (String, String)*): Request =
    headers.foldLeft(Request.get(URL(Path.decode(path))).addHeader("X-Forwarded-For", s"10.0.0.1, $ip")):
      case (request, (name, value)) => request.addHeader(name, value)

  private def serverGet(client: Client, url: String, ip: String): Task[(Int, String)] =
    client.addHeader("X-Forwarded-For", s"10.0.0.1, $ip").batched(Request.get(URL.decode(url).toOption.get))
      .flatMap(response => response.body.asString.map(response.status.code -> _))

  private val ok = Routes(Method.GET / trailing -> Handler.fromFunction[(Path, Request)](_ => Response.text("real")))

  private val chrome156 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"

  def spec = suite("guard")(
    suite("config")(
      test("bulkheads and actions parse"):
        assertTrue(
          GuardConfig.parseBulkheads("regular=24/48, suspect=4/0") == Right(Map(PoolName("regular") -> GuardConfig.Pool(24, 48), PoolName("suspect") -> GuardConfig.Pool(4, 0))),
          GuardConfig.parseBulkheads("regular=0/1").isLeft,
          GuardConfig.parseBulkheads("regular=24").isLeft,
          Action.parse("BULKHEAD:suspect") == Right(Action.Bulkhead(PoolName("suspect"))),
          Action.parse("bulkhead:").isLeft,
          Action.parse("block") == Right(Action.Block),
        )
      ,
      test("reads environment variables under the prefix, keeping defaults for the rest"):
        val provider = ConfigProvider.fromMap(Map(
          "WJ_MODE" -> "observe",
          "WJ_BULKHEADS" -> "suspect=4/8",
          "WJ_ACTION_SUSPECT" -> "bulkhead:suspect",
          "WJ_BLOCK_RESPONSE" -> "429",
          "WJ_DISABLED_DETECTORS" -> "swarm, probe",
          "WJ_SWARM_WINDOW" -> "3s",
        ))
        for
          config <- provider.load(GuardConfig.config("WJ"))
          swarm  <- provider.load(Swarm.settings("WJ"))
        yield assertTrue(
          config.mode == GuardConfig.Mode.Observe,
          config.action(Tier.Suspect) == Action.Bulkhead(PoolName("suspect")),
          config.action(Tier.Confirmed) == Action.Block,
          config.blockResponse == GuardConfig.BlockResponse.TooManyRequests,
          config.disabledDetectors == Set(DetectorName("swarm"), DetectorName("probe")),
          config.flagFor == 10.minutes,
          swarm == Swarm.Settings(3.seconds, 4),
        )
      ,
      test("an action naming an undefined bulkhead fails to build"):
        val config = GuardConfig(actions = Map(Tier.Suspect -> Action.Bulkhead(PoolName("nope"))))
        ZIO.scoped(Guard.make(config, Chunk.empty)).exit.map(exit => assertTrue(exit.isFailure))
    ),
    suite("detectors")(
      test("client IP is the trusted hop from the end of X-Forwarded-For"):
        val request = get("/", "34.1.2.3")
        assertTrue(
          ClientId.forwardedFor(1)(request) == Some(ClientIp("34.1.2.3")),
          ClientId.forwardedFor(2)(request) == Some(ClientIp("10.0.0.1")),
          Network.of(ClientIp("34.1.2.3")).value == "34.1.0.0/16",
        )
      ,
      test("probe paths and probe referers"):
        for
          probe     <- reasonOf(Probe.path(), get("/947870aad14388ee.mkv", "1.1.1.1"))
          fromProbe <- reasonOf(Probe.referer(), get("/listfiles/a/b", "1.1.1.1", "Referer" -> "https://www.webjars.org/abcdef0123.mov"))
        yield assertTrue(
          Probe.randomMedia(Path.decode("/947870aad14388ee075d2ba0b537c4a8e673.mkv")),
          !Probe.randomMedia(Path.decode("/favicon.ico")),
          !Probe.randomMedia(Path.decode("/files/abcdef0123.mp4")),
          probe == Some(Probe.pathReason),
          fromProbe == Some(Probe.refererReason),
        )
      ,
      test("client hints that contradict the Chrome User-Agent"):
        for
          consistent <- hints("User-Agent" -> chrome156, "Sec-CH-UA" -> "\"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"156\", \"Google Chrome\";v=\"156\"")
          mismatched <- hints("User-Agent" -> chrome156, "Sec-CH-UA" -> "\"Chromium\";v=\"157\", \"Google Chrome\";v=\"157\"")
          missing    <- hints("User-Agent" -> chrome156)
          firefox    <- hints("User-Agent" -> "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0")
        yield assertTrue(consistent.isEmpty, mismatched == Some(ClientHints.mismatch), missing == Some(ClientHints.missing), firefox.isEmpty)
      ,
      test("swarm: the same key from the threshold-th distinct client within the window"):
        ZIO.scoped:
          for
            swarm  <- Swarm.make(Swarm.Settings(5.seconds, 3), r => Some(r.path.encode))
            first  <- fired(swarm, "1.1.1.1")
            repeat <- fired(swarm, "1.1.1.1")
            second <- fired(swarm, "2.2.2.2")
            third  <- fired(swarm, "3.3.3.3")
            _      <- TestClock.adjust(6.seconds)
            later  <- fired(swarm, "4.4.4.4")
          yield assertTrue(!first, !repeat, !second, third, !later)
      ,
      test("new keys per client: only costly keys count, limited per window"):
        ZIO.scoped:
          for
            detector <- NewKeyPerClient.make[String](NewKeyPerClient.Settings(2, 10.minutes), r => Some(r.path.encode), k => ZIO.succeed(k != "/cached"))
            results  <- ZIO.foreach(List("/a", "/b", "/cached", "/c"))(verdictFor(detector, _, "1.1.1.1"))
            other    <- verdictFor(detector, "/d", "2.2.2.2")
            _        <- TestClock.adjust(11.minutes)
            later    <- verdictFor(detector, "/e", "1.1.1.1")
          yield assertTrue(
            results.take(3).forall(_.isEmpty),
            results(3).flatMap(_.response).map(_.status) == Some(Status.TooManyRequests),
            other.isEmpty,
            later.isEmpty,
          )
      ,
      test("new keys per crawler: one budget across a crawler's IPs, anyone else by IP"):
        val meta = "Mozilla/5.0 (compatible; meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))"
        ZIO.scoped:
          for
            detector <- NewKeyPerClient.make[String](NewKeyPerClient.Settings(2, 10.minutes), r => Some(r.path.encode), _ => ZIO.succeed(true),
                          ClientKey.crawlerOrIp())
            first    <- detector.check(get("/a", "57.141.0.1", "User-Agent" -> meta), ClientIp("57.141.0.1"))
            second   <- detector.check(get("/b", "57.141.0.2", "User-Agent" -> meta), ClientIp("57.141.0.2"))
            third    <- detector.check(get("/c", "57.141.0.3", "User-Agent" -> meta), ClientIp("57.141.0.3"))
            browser  <- ZIO.foreach(List("/d", "/e"))(verdictFor(detector, _, "57.141.0.3"))
          yield assertTrue(
            first.isEmpty,
            second.isEmpty,
            third.flatMap(_.response).map(_.status) == Some(Status.TooManyRequests),
            third.exists(!_.flag),
            browser.forall(_.isEmpty),
            Crawler.identify(get("/", "1.1.1.1", "User-Agent" -> "Mozilla/5.0 (compatible; Googlebot/2.1)")) == Some("googlebot"),
            Crawler.identify(get("/", "1.1.1.1", "User-Agent" -> chrome156)).isEmpty,
          )
    ),
    suite("guard")(
      test("a probe gets a 404, the client stays flagged; observe mode only records"):
        ZIO.scoped:
          for
            enforce <- Guard.make(GuardConfig(), Chunk(Probe.path()))
            routes   = ok @@ enforce.middleware
            probe   <- routes.runZIO(get("/947870aad14388ee.mkv", "1.1.1.1"))
            after   <- text(routes, get("/listfiles/a/b", "1.1.1.1"))
            other   <- text(routes, get("/listfiles/a/b", "2.2.2.2"))
            _       <- TestClock.adjust(11.minutes)
            expired <- text(routes, get("/listfiles/a/b", "1.1.1.1"))
            observe <- Guard.make(GuardConfig(mode = GuardConfig.Mode.Observe), Chunk(Probe.path()))
            watched <- text((ok @@ observe.middleware), get("/947870aad14388ee.mkv", "3.3.3.3"))
            verdict <- observe.judge(get("/947870aad14388ee.mkv", "3.3.3.3"), ClientIp("3.3.3.3"))
          yield assertTrue(
            probe.status == Status.NotFound,
            after.isEmpty,
            other == "real",
            expired == "real",
            watched == "real",
            verdict.map(_.tier) == Some(Tier.Confirmed),
          )
      ,
      test("on a running server, a probe of a path no route serves is judged, and the routes still serve"):
        ZIO.scoped:
          for
            guard   <- Guard.make(GuardConfig(), Chunk(Probe.path(Probe.suspectPath)))
            routes   = Routes(Method.GET / "page" -> Handler.text("real")) @@ guard.middleware
            port    <- Server.install(routes)
            client  <- ZIO.service[Client]
            base     = s"http://localhost:$port"
            served  <- serverGet(client, s"$base/page", "4.4.4.4")
            missing <- serverGet(client, s"$base/nothing-here", "4.4.4.4")
            probe   <- serverGet(client, s"$base/.env", "5.5.5.5")
            after   <- serverGet(client, s"$base/page", "5.5.5.5")
          yield assertTrue(
            served == (200, "real"),
            missing._1 == 404,
            probe._1 == 404,
            after._2 != "real",
          )
        .provide(Server.defaultWith(_.onAnyOpenPort), Client.default)
      ,
      test("an app's own catch-all routes still serve, guarded, on a running server"):
        ZIO.scoped:
          for
            guard  <- Guard.make(GuardConfig(), Chunk(Probe.path(Probe.suspectPath)))
            any     = Routes(RoutePattern.any -> Handler.text("relay")) @@ guard.middleware
            tail    = Routes(Method.GET / "page" -> Handler.text("real"), Method.ANY / trailing -> Handler.text("custom 404")) @@ guard.middleware
            port1  <- Server.install(any)
            client <- ZIO.service[Client]
            relayed <- serverGet(client, s"http://localhost:$port1/some/path", "6.6.6.6")
            probe   <- serverGet(client, s"http://localhost:$port1/.env", "7.7.7.7")
            after   <- serverGet(client, s"http://localhost:$port1/some/path", "7.7.7.7")
            port2  <- Server.install(tail)
            page    <- serverGet(client, s"http://localhost:$port2/page", "6.6.6.6")
            custom  <- serverGet(client, s"http://localhost:$port2/missing", "6.6.6.6")
          yield assertTrue(
            relayed == (200, "relay"),
            probe._1 == 404,
            after._2 != "relay",
            page == (200, "real"),
            custom == (200, "custom 404"),
          )
        .provide(Server.defaultWith(_.onAnyOpenPort), Client.default)
      ,
      test("a verdict's own response wins over the block response; disabled detectors don't run"):
        ZIO.scoped:
          for
            limit      <- NewKeyPerClient.make[String](NewKeyPerClient.Settings(1, 10.minutes), r => Some(r.path.encode), _ => ZIO.succeed(true))
            guard      <- Guard.make(GuardConfig(), Chunk(limit))
            routes      = ok @@ guard.middleware
            _          <- routes.runZIO(get("/a", "1.1.1.1"))
            limited    <- routes.runZIO(get("/b", "1.1.1.1"))
            // A rate limit doesn't flag the client: its free requests still pass.
            freeLimit  <- NewKeyPerClient.make[String](NewKeyPerClient.Settings(1, 10.minutes), r => Option.unless(r.path.encode == "/cached")(r.path.encode), _ => ZIO.succeed(true))
            free       <- Guard.make(GuardConfig(), Chunk(freeLimit))
            freeRoutes  = ok @@ free.middleware
            _          <- freeRoutes.runZIO(get("/a", "3.3.3.3"))
            _          <- freeRoutes.runZIO(get("/b", "3.3.3.3"))
            cached     <- text(freeRoutes, get("/cached", "3.3.3.3"))
            off        <- Guard.make(GuardConfig(disabledDetectors = Set(Probe.pathName)), Chunk(Probe.path()))
            passed     <- text((ok @@ off.middleware), get("/947870aad14388ee.mkv", "2.2.2.2"))
          yield assertTrue(limited.status == Status.TooManyRequests, passed == "real", cached == "real")
      ,
      test("fromEnvironment applies the guard provided as a layer"):
        val routes = ok @@ Guard.fromEnvironment
        ZIO.scoped:
          for
            guard   <- Guard.make(GuardConfig(), Chunk(Probe.path()))
            blocked <- routes.runZIO(get("/947870aad14388ee.mkv", "1.1.1.1")).provideSomeEnvironment[Scope](_.add(guard))
            passed  <- routes.runZIO(get("/listfiles/a/b", "2.2.2.2")).provideSomeEnvironment[Scope](_.add(guard)).flatMap(_.body.asString)
            body    <- blocked.body.asString
          yield assertTrue(body.isEmpty, passed == "real")
      ,
      test("a full bulkhead sheds with 503 while other tiers pass"):
        val suspect = Detector.pure(DetectorName("ua")): (request, _) =>
          Option.when(request.headers.get("User-Agent").contains("bot"))(Verdict(Tier.Suspect, Reason("ua")))
        val config = GuardConfig(
          bulkheads = Map(PoolName("suspect") -> GuardConfig.Pool(1, 0)),
          actions = Map(Tier.Regular -> Action.Pass, Tier.Suspect -> Action.Bulkhead(PoolName("suspect")), Tier.Confirmed -> Action.Block),
        )
        ZIO.scoped:
          for
            gate        <- Promise.make[Nothing, Unit]
            slow         = Routes(Method.GET / trailing -> Handler.fromFunctionZIO[(Path, Request)](_ => gate.await.as(Response.text("real"))))
            guard       <- Guard.make(config, Chunk(suspect))
            routes       = slow @@ guard.middleware
            held        <- routes.runZIO(get("/x", "1.1.1.1", "User-Agent" -> "bot")).fork
            // Wait until the held request occupies the pool's only slot.
            _           <- guard.bulkheads(PoolName("suspect")).metrics.repeatUntil(_.inFlight == 1)
            shed        <- routes.runZIO(get("/x", "2.2.2.2", "User-Agent" -> "bot"))
            regular     <- routes.runZIO(get("/x", "3.3.3.3")).fork
            _           <- gate.succeed(())
            heldBody    <- text(held)
            regularBody <- text(regular)
          yield assertTrue(shed.status == Status.ServiceUnavailable, heldBody == "real", regularBody == "real")
    ),
    suite("hostile input")(
      test("guard_stats counts a bounded number of client-chosen keys"):
        for
          stats <- GuardStats.make(r => Some(r.path.encode), Map.empty, ZIO.succeed(0))
          _     <- ZIO.foreachDiscard(1 to GuardStats.maxTrackedKeys + 500)(i => stats.record(get(s"/p$i", "1.1.1.1"), ClientIp("1.1.1.1"), None))
          keys  <- stats.clientsByKey.toChunk
        yield assertTrue(keys.size == GuardStats.maxTrackedKeys)
      ,
      test("swarm still detects clients when one of them floods the key"):
        for
          swarm <- Swarm.make(Swarm.Settings(1.hour, 3), r => Some(r.path.encode))
          first <- swarm.check(get("/x", "1.1.1.1"), ClientIp("1.1.1.1"))
          other <- swarm.check(get("/x", "2.2.2.2"), ClientIp("2.2.2.2"))
          _     <- ZIO.foreachDiscard(1 to 2_000)(_ => swarm.check(get("/x", "1.1.1.1"), ClientIp("1.1.1.1")))
          third <- swarm.check(get("/x", "3.3.3.3"), ClientIp("3.3.3.3"))
        yield assertTrue(first.isEmpty, other.isEmpty, third.isDefined)
    ),
  ) @@ TestAspect.timeout(30.seconds)
