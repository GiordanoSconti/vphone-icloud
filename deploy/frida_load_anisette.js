/*
 * Load AnisetteRemote into the current process (akd / Preferences) via Frida.
 * Does not touch SystemHook / TweakLoader.
 * Prefer /tmp|/var/tmp — RootHide can hide jb paths from non-jb processes.
 */
(function () {
  var candidates = [
    "/tmp/AnisetteRemote.dylib",
    "/var/tmp/AnisetteRemote.dylib",
    "/usr/lib/TweakInject/AnisetteRemote.dylib",
    "/var/jb/Library/MobileSubstrate/DynamicLibraries/AnisetteRemote.dylib",
    "/var/containers/Bundle/Application/.jbroot-000114514191980C/Library/MobileSubstrate/DynamicLibraries/AnisetteRemote.dylib",
    "/var/containers/Bundle/Application/.jbroot-000114514191980C/usr/lib/TweakInject/AnisetteRemote.dylib"
  ];

  function alreadyLoaded() {
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
      if (mods[i].name.indexOf("AnisetteRemote") !== -1) return mods[i].path;
    }
    return null;
  }

  function resolveDlopen() {
    var names = ["dlopen", "dlopen$NOCANCEL"];
    for (var i = 0; i < names.length; i++) {
      var addr = null;
      try {
        if (typeof Module.getGlobalExportByName === "function") {
          addr = Module.getGlobalExportByName(names[i]);
        }
      } catch (_) {}
      if (!addr) {
        try {
          addr = Module.findExportByName("libdyld.dylib", names[i]);
        } catch (_) {}
      }
      if (!addr) {
        try {
          addr = Module.findExportByName(null, names[i]);
        } catch (_) {}
      }
      if (addr) return addr;
    }
    return null;
  }

  function resolveDlerror() {
    try {
      if (typeof Module.getGlobalExportByName === "function") {
        var a = Module.getGlobalExportByName("dlerror");
        if (a) return a;
      }
    } catch (_) {}
    try {
      return Module.findExportByName("libdyld.dylib", "dlerror") || Module.findExportByName(null, "dlerror");
    } catch (_) {
      return null;
    }
  }

  var existing = alreadyLoaded();
  if (existing) {
    console.log("[*] AnisetteRemote already loaded: " + existing);
    return;
  }

  var loaded = null;
  var lastErr = null;
  var dlopenAddr = resolveDlopen();
  var dlerrorAddr = resolveDlerror();
  console.log("[*] dlopen=" + dlopenAddr + " dlerror=" + dlerrorAddr);

  for (var i = 0; i < candidates.length; i++) {
    var path = candidates[i];
    try {
      loaded = Module.load(path);
      console.log("[+] Module.load OK: " + path);
      break;
    } catch (e1) {
      lastErr = e1;
      console.log("[-] Module.load fail " + path + ": " + e1);
      if (!dlopenAddr) continue;
      try {
        var dlopen = new NativeFunction(dlopenAddr, "pointer", ["pointer", "int"]);
        var p = Memory.allocUtf8String(path);
        var h = dlopen(p, 2); // RTLD_NOW
        if (!h.isNull()) {
          console.log("[+] dlopen OK: " + path);
          loaded = path;
          break;
        }
        if (dlerrorAddr) {
          var dlerror = new NativeFunction(dlerrorAddr, "pointer", []);
          var errp = dlerror();
          lastErr = errp.isNull() ? "dlopen null" : Memory.readUtf8String(errp);
        } else {
          lastErr = "dlopen null (no dlerror)";
        }
        console.log("[-] dlopen fail " + path + ": " + lastErr);
      } catch (e2) {
        lastErr = e2;
        console.log("[-] dlopen exception " + path + ": " + e2);
      }
    }
  }

  if (!loaded) {
    console.log("[!] Could not load AnisetteRemote: " + lastErr);
  } else {
    console.log("[*] post-load modules:");
    Process.enumerateModules().forEach(function (m) {
      if (m.name.indexOf("Anisette") !== -1 || m.path.indexOf("Anisette") !== -1) {
        console.log("    " + m.path);
      }
    });
  }
})();
