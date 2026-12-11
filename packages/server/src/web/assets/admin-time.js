// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Rewrites the text of <time datetime> elements to the browser's time zone (REQ-ADM-002). No network, no storage, no cookie: the UTC text stays when anything is missing.
/* global document */
(function () {
  var nodes = document.querySelectorAll("time[datetime]");
  var fmt;
  try {
    fmt = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
  } catch {
    return;
  }
  for (var i = 0; i < nodes.length; i++) {
    var d = new Date(nodes[i].getAttribute("datetime") || "");
    if (!isNaN(d.getTime())) nodes[i].textContent = fmt.format(d);
  }
})();
