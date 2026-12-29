# AGENTS.md: zio-http-guard

zio-http-guard is a ZIO HTTP library of guard middleware: the configurable `guard` package (detectors, tiers, actions, env-var config, `guard_stats`), plus the older bad-actor banning and crawler limiting.

## Agent tooling

- For Scala 3 and ZIO code (writing or reviewing it), follow `zen-of-scala`. For design, domain modeling, effects and testing strategy, follow `zen-of-james`. Read the relevant Skills in `.kiro/skills/` before working.

- Follow the `zen-of-projects` Skill (extract with `./sbta extractSkillsJars` into the gitignored `.kiro/skills/`); this file records only project-specific facts and exceptions.
- MCP server `sbta` (this build's `./sbta --mcp`, configured in `.mcp.json` and `.kiro/settings/mcp.json`, approved in `.claude/settings.json`): use it for all sbt work: `compile`, `test` (`full` for all), `run`, `check` after editing Scala 3 sources, `glob-search` / `inspect` / `symbol-location` for symbols, `sbt-task` for any other command. Its tools are deferred in Claude Code: load them with ToolSearch (search `sbta`). If it's unavailable, say so and use `./sbta <command>`. Logs: `project/target/sbta/mcp.log`.
- Maintenance routine: `.factory/MAINTENANCE.md` (weekly), following the `zen-of-projects` Skill.

## Build and exceptions

- Full validation: `Test / compile; testFull` (no `stage`: this is a library).
- `-release 17` targets Java 17 bytecode; CI builds on Java 25.
- rezilience stays on the version zio-mavencentral is built against: its minor releases aren't binary compatible.

## Hostile input

Anonymous clients choose the request path, `User-Agent` and `X-Forwarded-For` the guard keys on. Keep these limits when changing it:

- Per-interval `guard_stats` counters are bounded: `GuardStats.maxTracked` clients and `GuardStats.maxTrackedKeys` keys (a key defaults to the path). Keys over the cap are dropped, so a client that requests 10,000 unique paths early in an interval hides the later keys from `top_keys`.
- `Swarm` keeps, per key, each client's newest hit and only the newest `distinctClients` clients, so one client repeating a request can't push the others out; its key map is swept every 6 windows but is not capped, so a flood of unique keys can hold about 30s of requests.
- `NewKeyPerClient`'s per-client map is swept every minute but not capped.
- `Guard.flag` checks its size cap and inserts separately, so concurrent flags can overshoot `maxFlagged` slightly.
- The client IP is the `trustedHops`-th value from the end of `X-Forwarded-For`; earlier values are spoofable and never used.
