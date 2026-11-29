/*
 * Ensure AnisetteRemote is loaded, force a mint via ObjC if possible,
 * and log whether AuthKit anisette selectors are reachable.
 */
(function () {
  function loadAR() {
    var path =
      "/var/containers/Bundle/Application/.jbroot-000114514191980C/Library/MobileSubstrate/DynamicLibraries/AnisetteRemote.dylib";
    var found = Process.enumerateModules().some(function (m) {
      return m.path.indexOf("AnisetteRemote") !== -1;
    });
    if (found) {
      console.log("[*] AnisetteRemote already present");
      return;
    }
    try {
      Module.load(path);
      console.log("[+] loaded " + path);
    } catch (e) {
      console.log("[-] load failed: " + e);
    }
  }

  loadAR();

  if (!ObjC.available) {
    console.log("[-] ObjC unavailable");
    return;
  }

  var ctrl = ObjC.classes.AKAnisetteProvisioningController;
  console.log("[*] AKAnisetteProvisioningController: " + (ctrl ? "yes" : "NO"));
  if (ctrl) {
    try {
      var c = ctrl.alloc().init();
      var errPtr = Memory.alloc(Process.pointerSize);
      Memory.writePointer(errPtr, NULL);
      var data = c["- anisetteDataWithError:"](errPtr);
      console.log("[*] anisetteDataWithError => " + data);
    } catch (e) {
      console.log("[-] anisetteDataWithError call failed: " + e);
    }
  }

  // Watch outbound bridge traffic briefly
  var NSURLSession = ObjC.classes.NSURLSession;
  if (NSURLSession) {
    Interceptor.attach(ObjC.classes.NSURLSession["- dataTaskWithRequest:completionHandler:"].implementation, {
      onEnter: function (args) {
        try {
          var req = new ObjC.Object(args[2]);
          var url = req.URL().absoluteString().toString();
          if (url.indexOf("6972") !== -1 || url.indexOf("get_headers") !== -1) {
            console.log("[http] " + url);
          }
        } catch (_) {}
      }
    });
    console.log("[*] hooked NSURLSession dataTaskWithRequest");
  }
})();
