// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import { installShutdown } from "../src/shutdown.js";

// Final review round 1 (Rex-6): SIGTERM and SIGINT close the server, which runs its close hooks (timers stopped, the projection idle, the keyring and
// the pools closed), and only then end the process. Node's default for SIGTERM kills the process with none of that.
describe("shutdown on SIGTERM and SIGINT", () => {
  const setup = (close: () => Promise<void>) => {
    const proc = new EventEmitter();
    const exit = vi.fn();
    const log: string[] = [];
    installShutdown({ close }, { proc, exit, log: (m) => log.push(m), timeoutMs: 50 });
    return { proc, exit, log };
  };

  it.each(["SIGTERM", "SIGINT"])("%s closes the server and then exits 0", async (signal) => {
    const order: string[] = [];
    const proc = new EventEmitter();
    const exit = vi.fn(() => void order.push("exit"));
    installShutdown({ close: async () => void order.push("closed") }, { proc, exit, log: () => undefined, timeoutMs: 50 });
    proc.emit(signal);
    await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(0));
    expect(order).toEqual(["closed", "exit"]);
  });

  it("a second signal while closing does not close twice", async () => {
    let release: () => void = () => undefined;
    const close = vi.fn(() => new Promise<void>((r) => (release = r)));
    const proc = new EventEmitter();
    const exit = vi.fn();
    installShutdown({ close }, { proc, exit, log: () => undefined, timeoutMs: 5000 });
    proc.emit("SIGTERM");
    proc.emit("SIGINT");
    expect(close).toHaveBeenCalledTimes(1);
    release();
    await vi.waitFor(() => expect(exit).toHaveBeenCalledTimes(1));
  });

  it("a close that fails exits 1, and one that hangs is cut off after the timeout and exits 1", async () => {
    const failing = setup(async () => Promise.reject(new Error("pool did not end")));
    failing.proc.emit("SIGTERM");
    await vi.waitFor(() => expect(failing.exit).toHaveBeenCalledWith(1));
    const hanging = setup(() => new Promise<void>(() => undefined));
    hanging.proc.emit("SIGTERM");
    await vi.waitFor(() => expect(hanging.exit).toHaveBeenCalledWith(1), { timeout: 2000 });
  });

  it("logs that it is shutting down, without any detail of a failure", async () => {
    const { proc, exit, log } = setup(async () => Promise.reject(new Error("secret detail")));
    proc.emit("SIGTERM");
    await vi.waitFor(() => expect(exit).toHaveBeenCalled());
    expect(log.join("\n")).toMatch(/shutting down/);
    expect(log.join("\n")).not.toContain("secret detail");
  });
});
