# hyperlane-plugin-scheduler

Background async interval and 5-field cron job scheduler for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- Fixed-interval (`add_interval_job`) and 5-field UTC cron (`add_cron_job`, including `@hourly`/`@daily`/`@weekly`/`@monthly`) schedules.
- Lock-free `AtomicBool` overlap protection (`skip_if_running`).
- Isolated Tokio task execution so job panics never terminate the scheduler loop.
- Lock-free atomic `JobMetrics` counters (`runs`, `successes`, `failures`, `panics`, `skipped`) and graceful `shutdown().await`.
