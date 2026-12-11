// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Reads chosen chain head files into the log check textarea (REQ-ADM-061). The server renders the textarea alone; this script shows the file picker and relabels the
// textarea. It adds the files' content to the textarea and never submits the form. Anything missing leaves the page as the server made it.
/* global document */
(function () {
  var pick = document.getElementById("heads-pick");
  var file = document.getElementById("heads-file");
  var area = document.getElementById("heads");
  var status = document.getElementById("heads-status");
  var label = document.querySelector('label[for="heads"]');
  if (!pick || !file || !area || !status || !label) return;
  pick.removeAttribute("hidden");
  label.textContent = "Or paste the chain heads";
  file.addEventListener("change", function () {
    var files = Array.prototype.slice.call(file.files || []);
    var failed = [];
    var added = 0;
    var work = files.map(function (f) {
      var read = typeof f.text === "function" ? f.text() : Promise.reject(new Error("unreadable"));
      return read.then(
        function (content) {
          area.value = area.value ? area.value.replace(/\s*$/, "") + "\n" + content : content;
          added += 1;
        },
        function () {
          failed.push(f.name);
        },
      );
    });
    Promise.all(work).then(function () {
      var parts = [];
      if (added > 0) parts.push(added === 1 ? "1 file added. Press Check the audit log." : added + " files added. Press Check the audit log.");
      for (var i = 0; i < failed.length; i++) parts.push(failed[i] + " could not be read. Choose another file.");
      status.textContent = parts.join(" ");
    });
  });
})();
