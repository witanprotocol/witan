// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D5: the only file that touches it. S-nn holds the quarterly items: TC-LEAK-012, 013 and 077.
import { runOnOwnDeployment } from "./nn-deployment.js";

runOnOwnDeployment({ which: "quarterly", urlEnv: "WITAN_CONFORMANCE_URL_D5", defaultUrl: "http://localhost:3120", httpPortEnv: "WITAN_CONFORMANCE_D5_HARNESS_HTTP_PORT", httpPort: 8082, httpsPortEnv: "WITAN_CONFORMANCE_D5_HARNESS_HTTPS_PORT", httpsPort: 8445 });
