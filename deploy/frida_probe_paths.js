/* Probe control files vs Anisette copies from inside akd. */
(function () {
  var candidates = [
    "/var/mobile/Library/Caches/plain_test.txt",
    "/var/mobile/Library/Caches/rand.bin",
    "/var/mobile/Library/Caches/libAuthSupport.dylib",
    "/var/mobile/Library/Caches/A0helper.dylib",
    "/tmp/libAuthSupport.dylib"
  ];

  var accessPtr =
    (typeof Module.getGlobalExportByName === "function" && Module.getGlobalExportByName("access")) ||
    Module.findExportByName(null, "access");
  var accessFn = accessPtr
    ? new NativeFunction(accessPtr, "int", ["pointer", "int"])
    : null;

  candidates.forEach(function (path) {
    var vis = "?";
    if (accessFn) {
      var p = Memory.allocUtf8String(path);
      var r = accessFn(p, 0); // F_OK
      vis = r === 0 ? "VISIBLE" : "hidden(" + r + ")";
    }
    console.log("[access] " + vis + "  " + path);
  });

  // Try writing a file from inside akd and see if we can read it back
  try {
    var openPtr =
      (typeof Module.getGlobalExportByName === "function" && Module.getGlobalExportByName("open")) ||
      Module.findExportByName(null, "open");
    var writePtr =
      (typeof Module.getGlobalExportByName === "function" && Module.getGlobalExportByName("write")) ||
      Module.findExportByName(null, "write");
    var closePtr =
      (typeof Module.getGlobalExportByName === "function" && Module.getGlobalExportByName("close")) ||
      Module.findExportByName(null, "close");
    var openFn = new NativeFunction(openPtr, "int", ["pointer", "int", "int"]);
    var writeFn = new NativeFunction(writePtr, "int", ["int", "pointer", "int"]);
    var closeFn = new NativeFunction(closePtr, "int", ["int"]);
    var path = "/var/mobile/Library/Caches/akd_wrote.txt";
    var p = Memory.allocUtf8String(path);
    var fd = openFn(p, 0x601, 0x1a4); // O_CREAT|O_TRUNC|O_WRONLY, 0644
    console.log("[write] open fd=" + fd + " path=" + path);
    if (fd >= 0) {
      var buf = Memory.allocUtf8String("from-akd\n");
      var n = writeFn(fd, buf, 8);
      closeFn(fd);
      console.log("[write] wrote bytes=" + n);
      var r2 = accessFn(p, 0);
      console.log("[write] access after=" + (r2 === 0 ? "VISIBLE" : "hidden"));
    }
  } catch (e) {
    console.log("[write] err " + e);
  }
})();
