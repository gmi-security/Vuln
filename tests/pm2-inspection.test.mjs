import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectPm2Service } from "../ops/pm2-inspection.mjs";

test("PM2 inspection identifies the existing daemon and all application roles without exposing environment values", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-pm2-"));
  try {
    const proc = join(root, "proc"), release = join(root, "release");
    await mkdir(proc); await mkdir(release);
    const records = [
      [100, 1, "PM2 v7.0.4: God Daemon", ""],
      [101, 100, `/usr/bin/node\0${join(release, "scripts", "start-app.mjs")}\0`, "VULN_RUNTIME_SPLIT=true\0VULN_PLATFORM_STORE=sql\0VULN_DISABLE_SCHEDULER=false\0VULN_SPOTLIGHT_SUMMARY_WORKER_ENABLED=true\0SECRET=hidden\0"],
      [102, 101, `/usr/bin/node\0${join(release, "scripts", "runtime-server.mjs")}\0`, "VULN_RUNTIME_ROLE=worker\0VULN_RUNTIME_SPLIT=true\0VULN_PLATFORM_STORE=sql\0VULN_DISABLE_SCHEDULER=false\0VULN_SPOTLIGHT_SUMMARY_WORKER_ENABLED=true\0SECRET=hidden\0"],
      [103, 101, `/usr/bin/node\0--max-old-space-size=1024\0${join(release, "scripts", "runtime-server.mjs")}\0`, "VULN_RUNTIME_ROLE=summary\0SECRET=hidden\0"],
      [104, 101, `/usr/bin/node\0${join(release, "scripts", "runtime-server.mjs")}\0`, "VULN_RUNTIME_ROLE=web\0SECRET=hidden\0"],
      [200, 1, "PM2 v7.0.4: God Daemon", ""],
    ];
    for (const [pid, ppid, command, environment] of records) {
      await mkdir(join(proc, String(pid)));
      await writeFile(join(proc, String(pid), "status"), `Pid:\t${pid}\nPPid:\t${ppid}\nUid:\t${pid === 200 ? 1002 : 0}\t0\t0\t0\n`);
      await writeFile(join(proc, String(pid), "stat"), `${pid} (node) S ${Array(18).fill("0").join(" ")} ${pid * 10} 0\n`);
      await writeFile(join(proc, String(pid), "cmdline"), Buffer.from(command));
      await writeFile(join(proc, String(pid), "environ"), Buffer.from(environment));
    }
    const result = await inspectPm2Service({ serviceUnit: "pm2-root.service", runtimeUid: 0,
      entrypoint: "scripts/start-app.mjs", nodeExecutable: "/usr/bin/node" }, {
      procRoot: proc, serviceOutput: async () => "ActiveState=active\nMainPID=100\n",
      readLink: async path => path.endsWith("cwd") ? release : "/usr/bin/node",
    });
    assert.equal(result.ok, true);
    assert.equal(result.supervisorPid, 101);
    assert.deepEqual(result.roles, { worker: 102, summary: 103, web: 104 });
    assert.equal(result.runtime.split, true);
    assert.equal(result.runtime.sql, true);
    assert.equal(result.runtime.schedulerEnabled, true);
    assert.equal(JSON.stringify(result).includes("hidden"), false);
    assert.equal(result.serviceUid, 0);
    assert.equal(result.cwd, release);
    let changed = false;
    const reused = await inspectPm2Service({ serviceUnit: "pm2-root.service", runtimeUid: 0,
      entrypoint: "scripts/start-app.mjs", nodeExecutable: "/usr/bin/node" }, {
      procRoot: proc, serviceOutput: async () => "ActiveState=active\nMainPID=100\n",
      readLink: async path => {
        if (path.endsWith("101\\cwd") || path.endsWith("101/cwd")) {
          if (!changed) {
            changed = true;
            await writeFile(join(proc, "101", "stat"), `101 (node) S ${Array(18).fill("0").join(" ")} 9999 0\n`);
          }
          return release;
        }
        return path.endsWith("cwd") ? release : "/usr/bin/node";
      },
    });
    assert.equal(reused.code, "PROCESS_IDENTITY_MISMATCH");
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("inactive service and ambiguous supervisor fail closed", async () => {
  assert.equal((await inspectPm2Service({ serviceUnit: "pm2-root.service", runtimeUid: 0,
    nodeExecutable: "/usr/bin/node", entrypoint: "scripts/start-app.mjs" },
    { serviceOutput: async () => "ActiveState=inactive\nMainPID=0\n" })).code, "SERVICE_INACTIVE");
});
