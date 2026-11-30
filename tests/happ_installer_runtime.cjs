const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const panel = path.join(__dirname, "..", "src", "wg_panel");
const template = fs.readFileSync(path.join(panel, "templates", "device_setup.html"), "utf8");
const probe = template.match(/<script id="happ-windows-architecture">([\s\S]*?)<\/script>/)[1];
const releaseScript = fs.readFileSync(path.join(panel, "static", "happ-installer.js"), "utf8");
const turn = () => new Promise(setImmediate);

function architectureProbe(agent) {
  const dataset = {};
  const timers = new Set();
  vm.runInNewContext(probe, {
    navigator: {userAgentData: agent},
    document: {documentElement: {dataset}},
    window: {
      setTimeout: (callback, delay) => {
        assert.equal(delay, 150);
        timers.add(callback);
        return callback;
      },
      clearTimeout: (callback) => timers.delete(callback),
    },
  });
  return {dataset, expire: () => timers.forEach((callback) => callback())};
}

async function checkArchitecture() {
  for (const [architecture, bitness, expected] of [
    ["x86", "64", "x64"], ["arm", "64", "arm64"], ["x86", "32", "unsupported"],
    ["arm", "32", "unsupported"], ["", "", undefined],
  ]) {
    const {dataset} = architectureProbe({
      platform: "Windows",
      getHighEntropyValues: async () => ({architecture, bitness}),
    });
    assert.equal(dataset.happWindowsArchitecture, "pending");
    await turn();
    assert.equal(dataset.happWindowsArchitecture, expected);
  }
  assert.deepEqual(architectureProbe(undefined).dataset, {});
  assert.deepEqual(architectureProbe({platform: "Linux", getHighEntropyValues: async () => {}}).dataset, {});
  const denied = architectureProbe({
    platform: "Windows",
    getHighEntropyValues: () => Promise.reject(new Error("Blocked")),
  });
  await turn();
  assert.deepEqual(denied.dataset, {});

  let provideHints;
  const slow = architectureProbe({
    platform: "Windows",
    getHighEntropyValues: () => new Promise((resolve) => { provideHints = resolve; }),
  });
  assert.equal(slow.dataset.happWindowsArchitecture, "pending");
  slow.expire();
  assert.deepEqual(slow.dataset, {});
  provideHints({architecture: "arm", bitness: "64"});
  await turn();
  assert.deepEqual(slow.dataset, {});
}

function download(arch) {
  return {
    dataset: {happInstaller: arch},
    href: `https://github.com/Happ-proxy/happ-desktop/releases/latest/download/setup-Happ.${arch}.exe`,
  };
}

async function checkRelease() {
  let links = [download("x64"), download("arm64")];
  let outcome = "release";
  let expire;
  let now = 1;
  const events = new Map();
  const resolved = "https://github.com/Happ-proxy/happ-desktop/releases/download/1.2.3/setup-Happ.arm64.exe";
  vm.runInNewContext(releaseScript, {
    document: {
      currentScript: {dataset: {release: "/help/install/happ-release.json"}},
      querySelectorAll: () => links,
      addEventListener: (event, callback) => events.set(event, callback),
    },
    Date: {now: () => now},
    window: {
      setTimeout: (callback, delay) => {
        assert.equal(delay, 300000);
        expire = callback;
      },
      clearTimeout: () => {},
    },
    fetch: async (url) => {
      assert.equal(url, "/help/install/happ-release.json");
      if (outcome === "offline") throw new Error("Unavailable");
      return {ok: true, json: async () => ({tag: "1.2.3", links: {arm64: resolved}})};
    },
  });
  assert.deepEqual(links, [download("x64"), download("arm64")]);
  await turn();
  assert.equal(links[1].href, resolved);
  assert.deepEqual(links[0], download("x64"));

  links = [download("arm64")];
  await events.get("device-view")();
  assert.equal(links[0].href, resolved);

  expire();
  assert.deepEqual(links, [download("arm64")]);
  now += 300001;
  outcome = "offline";
  await events.get("device-platform")();
  assert.deepEqual(links, [download("arm64")]);
}

(async () => {
  await checkArchitecture();
  await checkRelease();
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
