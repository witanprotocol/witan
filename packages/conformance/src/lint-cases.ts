// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A source check for the case files (run by test/case-usage.test.ts over src/cases/*.ts, support.ts excepted).
// `notBuilt("<id>", "<reason>")` is the only way to declare a not-built case. It must be a statement of its own,
// directly in the body of a `describe(...)` callback, with two string literals. It must not be aliased, passed or
// returned, and `.todo` must not appear anywhere in a case file: a not-built case is an `it.todo` made by notBuilt
// and nothing else, so no case code can run under a not-built name. The modifiers fails, skipIf, runIf and only are
// rejected too (the error reporter fails the gate on them at run time as well).
import ts from "typescript";

// vitest modifiers that invert or waive a result (`fails` turns a failure green, `skipIf`/`runIf` drop a case by a
// condition, `only` drops every other case). A case file never needs them: a skip is `it.skip` plus a known-skips line.
const WAIVERS = /^(fails|skipIf|runIf|only)$/;

export function checkCaseSource(file: string, text: string): string[] {
  const problems: string[] = [];
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const at = (n: ts.Node): string => `${file}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
  const isLiteral = (n: ts.Node | undefined): boolean => n !== undefined && ts.isStringLiteral(n);
  const inDescribeBody = (stmt: ts.Node): boolean => {
    const block = stmt.parent;
    if (!ts.isBlock(block)) return false;
    const fn = block.parent;
    if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false;
    const call = fn.parent;
    return ts.isCallExpression(call) && ts.isIdentifier(call.expression) && call.expression.text === "describe" && call.arguments[1] === fn;
  };
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && /\bnot-built(\.js)?$/.test(n.moduleSpecifier.text)) problems.push(`${at(n)}: import notBuilt from ./support.js only`);
    if (ts.isIdentifier(n) && /^(notYet|NotBuiltYet)$/.test(n.text)) problems.push(`${at(n)}: ${n.text} must not be used in case files`);
    if (ts.isPropertyAccessExpression(n) && n.name.text === "todo") problems.push(`${at(n)}: .todo is only for notBuilt`);
    if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression) && n.argumentExpression.text === "todo") problems.push(`${at(n)}: .todo is only for notBuilt`);
    if (ts.isPropertyAccessExpression(n) && WAIVERS.test(n.name.text)) problems.push(`${at(n)}: .${n.name.text} is not allowed in a case file`);
    if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression) && WAIVERS.test(n.argumentExpression.text)) problems.push(`${at(n)}: ["${n.argumentExpression.text}"] is not allowed in a case file`);
    if (ts.isPropertyAssignment(n) && (ts.isIdentifier(n.name) || ts.isStringLiteralLike(n.name)) && WAIVERS.test(n.name.text)) problems.push(`${at(n)}: the ${n.name.text} option is not allowed in a case file`);
    if (ts.isShorthandPropertyAssignment(n) && WAIVERS.test(n.name.text)) problems.push(`${at(n)}: the ${n.name.text} option is not allowed in a case file`);
    if (ts.isIdentifier(n) && n.text === "notBuilt") {
      const p = n.parent;
      if (ts.isImportSpecifier(p)) return; // the import
      if (ts.isCallExpression(p) && p.expression === n) {
        const [a, b, ...more] = p.arguments;
        if (!isLiteral(a) || !isLiteral(b) || more.length > 0) problems.push(`${at(p)}: notBuilt must be called with exactly two string literals (id, reason)`);
        if (!ts.isExpressionStatement(p.parent) || !inDescribeBody(p.parent)) problems.push(`${at(p)}: notBuilt must be a statement directly in a describe(...) callback, never inside a test, hook or helper`);
        return;
      }
      problems.push(`${at(n)}: notBuilt must only be called, never aliased, passed or returned`);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return problems;
}
