// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D6: the only file that touches it. S-nn holds the ranking items: TC-LEAK-076.
import { runOnOwnDeployment } from "./nn-deployment.js";

runOnOwnDeployment({ which: "ranking", urlEnv: "WITAN_CONFORMANCE_URL_D6", defaultUrl: "http://localhost:3130", httpPortEnv: "WITAN_CONFORMANCE_D6_HARNESS_HTTP_PORT", httpPort: 8083, httpsPortEnv: "WITAN_CONFORMANCE_D6_HARNESS_HTTPS_PORT", httpsPort: 8446 });
