// Pure readiness classification for the future host adapter. A ready result
// is not sufficient to authorize activation or prove process identity.
export function assessReadiness(health) {
  const checks = {
    readReady: health?.readReady === true,
    writeReady: health?.writeReady === true,
    persistenceEnabled: health?.persistence?.enabled === true,
    databaseReachable: health?.persistence?.dbReachable === true,
    persistenceUnblocked: health?.persistence?.blocked === false,
  };
  return { ready: Object.values(checks).every(Boolean), checks };
}
