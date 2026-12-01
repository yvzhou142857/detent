/**
 * Zero-eval recursive-descent Declarative Policy AST Lexer, Parser & Evaluator.
 *
 * Grammar (precedence low -> high):
 *   expr       := orExpr
 *   orExpr     := andExpr ( '||' andExpr )*
 *   andExpr    := cmpExpr ( '&&' cmpExpr )*
 *   cmpExpr    := addExpr ( ('==='|'=='|'!=='|'!='|'<='|'>='|'<'|'>'|'in') addExpr )?
 *   addExpr    := mulExpr ( ('+'|'-') mulExpr )*
 *   mulExpr    := unaryExpr ( ('*'|'/') unaryExpr )*
 *   unaryExpr  := '!' unaryExpr | '-' unaryExpr | primary
 *   primary    := NUMBER | STRING | 'true' | 'false' | 'null'
 *               | '[' (expr (',' expr)*)? ']'
 *               | '(' expr ')'
 *               | IDENT ('.' IDENT)*
 */

export type AstNode =
  | { type: "Literal"; value: string | number | boolean | null }
  | { type: "ArrayLiteral"; elements: AstNode[] }
  | { type: "IdentifierPath"; segments: string[] }
  | { type: "UnaryOp"; operator: "!" | "-"; operand: AstNode }
  | {
      type: "BinaryOp";
      operator:
        | "||"
        | "&&"
        | "==="
        | "=="
        | "!=="
        | "!="
        | "<"
        | "<="
        | ">"
        | ">="
        | "in"
        | "+"
        | "-"
        | "*"
        | "/";
      left: AstNode;
      right: AstNode;
    };

type TokenKind =
  | "NUMBER"
  | "STRING"
  | "IDENT"
  | "OP"
  | "LPAREN"
  | "RPAREN"
  | "LBRACKET"
  | "RBRACKET"
  | "COMMA"
  | "DOT"
  | "EOF";

interface Token {
  kind: TokenKind;
  value: string;
  pos: number;
}

const MULTI_CHAR_OPS = new Set(["===", "!==", "==", "!=", "<=", ">=", "&&", "||"]);
const SINGLE_CHAR_OPS = new Set(["<", ">", "!", "+", "-", "*", "/"]);

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;

  while (i < source.length) {
    const ch = source[i]!;
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    if (ch === "(") {
      tokens.push({ kind: "LPAREN", value: ch, pos: i++ });
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "RPAREN", value: ch, pos: i++ });
      continue;
    }
    if (ch === "[") {
      tokens.push({ kind: "LBRACKET", value: ch, pos: i++ });
      continue;
    }
    if (ch === "]") {
      tokens.push({ kind: "RBRACKET", value: ch, pos: i++ });
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "COMMA", value: ch, pos: i++ });
      continue;
    }
    if (ch === ".") {
      tokens.push({ kind: "DOT", value: ch, pos: i++ });
      continue;
    }

    // String literal
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i++;
      let buf = "";
      let closed = false;
      while (i < source.length) {
        const c = source[i]!;
        if (c === "\\" && i + 1 < source.length) {
          buf += source[i + 1]!;
          i += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          i += 1;
          break;
        }
        buf += c;
        i += 1;
      }
      if (!closed) {
        throw new Error(`Unterminated string literal at position ${start}`);
      }
      tokens.push({ kind: "STRING", value: buf, pos: start });
      continue;
    }

    // Number literal
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < source.length && /[0-9.]/.test(source[i]!)) {
        i += 1;
      }
      const raw = source.slice(start, i);
      if (!/^\d+(?:\.\d+)?$/.test(raw)) {
        throw new Error(`Malformed numeric literal "${raw}" at position ${start}`);
      }
      tokens.push({ kind: "NUMBER", value: raw, pos: start });
      continue;
    }

    // 3-char or 2-char operators
    const three = source.slice(i, i + 3);
    if (MULTI_CHAR_OPS.has(three)) {
      tokens.push({ kind: "OP", value: three, pos: i });
      i += 3;
      continue;
    }
    const two = source.slice(i, i + 2);
    if (MULTI_CHAR_OPS.has(two)) {
      tokens.push({ kind: "OP", value: two, pos: i });
      i += 2;
      continue;
    }
    if (SINGLE_CHAR_OPS.has(ch)) {
      tokens.push({ kind: "OP", value: ch, pos: i++ });
      continue;
    }

    // Identifier / keyword
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < source.length && /[A-Za-z0-9_$]/.test(source[i]!)) {
        i += 1;
      }
      const word = source.slice(start, i);
      if (word === "in") {
        tokens.push({ kind: "OP", value: "in", pos: start });
      } else {
        tokens.push({ kind: "IDENT", value: word, pos: start });
      }
      continue;
    }

    throw new Error(`Unexpected character "${ch}" at position ${i}`);
  }

  tokens.push({ kind: "EOF", value: "", pos: source.length });
  return tokens;
}

class Parser {
  private idx = 0;
  constructor(private readonly tokens: Token[]) {}

  private peek(): Token {
    return this.tokens[this.idx]!;
  }

  private consume(): Token {
    const tok = this.tokens[this.idx]!;
    this.idx += 1;
    return tok;
  }

  private matchOp(...ops: string[]): string | null {
    const tok = this.peek();
    if (tok.kind === "OP" && ops.includes(tok.value)) {
      this.idx += 1;
      return tok.value;
    }
    return null;
  }

  public parse(): AstNode {
    const node = this.parseOr();
    if (this.peek().kind !== "EOF") {
      throw new Error(
        `Unexpected token "${this.peek().value}" at position ${this.peek().pos}`
      );
    }
    return node;
  }

  private parseOr(): AstNode {
    let left = this.parseAnd();
    while (this.matchOp("||")) {
      const right = this.parseAnd();
      left = { type: "BinaryOp", operator: "||", left, right };
    }
    return left;
  }

  private parseAnd(): AstNode {
    let left = this.parseComparison();
    while (this.matchOp("&&")) {
      const right = this.parseComparison();
      left = { type: "BinaryOp", operator: "&&", left, right };
    }
    return left;
  }

  private parseComparison(): AstNode {
    const left = this.parseAdditive();
    const op = this.matchOp("===", "==", "!==", "!=", "<=", ">=", "<", ">", "in");
    if (!op) return left;
    const right = this.parseAdditive();
    return {
      type: "BinaryOp",
      operator: op as Extract<AstNode, { type: "BinaryOp" }>["operator"],
      left,
      right,
    };
  }

  private parseAdditive(): AstNode {
    let left = this.parseMultiplicative();
    let op = this.matchOp("+", "-");
    while (op) {
      const right = this.parseMultiplicative();
      left = { type: "BinaryOp", operator: op as "+" | "-", left, right };
      op = this.matchOp("+", "-");
    }
    return left;
  }

  private parseMultiplicative(): AstNode {
    let left = this.parseUnary();
    let op = this.matchOp("*", "/");
    while (op) {
      const right = this.parseUnary();
      left = { type: "BinaryOp", operator: op as "*" | "/", left, right };
      op = this.matchOp("*", "/");
    }
    return left;
  }

  private parseUnary(): AstNode {
    const op = this.matchOp("!", "-");
    if (op) {
      return {
        type: "UnaryOp",
        operator: op as "!" | "-",
        operand: this.parseUnary(),
      };
    }
    return this.parsePrimary();
  }

  private parsePrimary(): AstNode {
    const tok = this.peek();

    if (tok.kind === "NUMBER") {
      this.consume();
      return { type: "Literal", value: Number(tok.value) };
    }
    if (tok.kind === "STRING") {
      this.consume();
      return { type: "Literal", value: tok.value };
    }
    if (tok.kind === "IDENT") {
      this.consume();
      if (tok.value === "true") return { type: "Literal", value: true };
      if (tok.value === "false") return { type: "Literal", value: false };
      if (tok.value === "null") return { type: "Literal", value: null };
      const segments = [tok.value];
      while (this.peek().kind === "DOT") {
        this.consume();
        const next = this.consume();
        if (next.kind !== "IDENT") {
          throw new Error(`Expected property identifier after "." at position ${next.pos}`);
        }
        segments.push(next.value);
      }
      return { type: "IdentifierPath", segments };
    }
    if (tok.kind === "LPAREN") {
      this.consume();
      const inner = this.parseOr();
      const close = this.consume();
      if (close.kind !== "RPAREN") {
        throw new Error(`Expected ")" at position ${close.pos}`);
      }
      return inner;
    }
    if (tok.kind === "LBRACKET") {
      this.consume();
      const elements: AstNode[] = [];
      if (this.peek().kind !== "RBRACKET") {
        elements.push(this.parseOr());
        while (this.peek().kind === "COMMA") {
          this.consume();
          elements.push(this.parseOr());
        }
      }
      const close = this.consume();
      if (close.kind !== "RBRACKET") {
        throw new Error(`Expected "]" at position ${close.pos}`);
      }
      return { type: "ArrayLiteral", elements };
    }

    throw new Error(`Unexpected token "${tok.value || tok.kind}" at position ${tok.pos}`);
  }
}

export function parsePolicyAst(expression: string): AstNode {
  const trimmed = expression.trim();
  if (!trimmed) {
    throw new Error("Policy expression cannot be empty");
  }
  if (trimmed.length > 512) {
    throw new Error("Policy expression exceeds 512-character safety limit");
  }
  const tokens = tokenize(trimmed);
  return new Parser(tokens).parse();
}

function resolvePath(env: Record<string, unknown>, segments: string[]): unknown {
  let cursor: unknown = env;
  for (const seg of segments) {
    if (
      seg === "__proto__" ||
      seg === "constructor" ||
      seg === "prototype"
    ) {
      return undefined;
    }
    if (cursor === null || cursor === undefined || typeof cursor !== "object") {
      return undefined;
    }
    if (!Object.prototype.hasOwnProperty.call(cursor, seg)) {
      return undefined;
    }
    cursor = (cursor as Record<string, unknown>)[seg];
  }
  return cursor;
}

function countNodes(node: AstNode): number {
  switch (node.type) {
    case "Literal":
    case "IdentifierPath":
      return 1;
    case "ArrayLiteral":
      return 1 + node.elements.reduce((acc, el) => acc + countNodes(el), 0);
    case "UnaryOp":
      return 1 + countNodes(node.operand);
    case "BinaryOp":
      return 1 + countNodes(node.left) + countNodes(node.right);
  }
}

function evalNode(node: AstNode, env: Record<string, unknown>): unknown {
  switch (node.type) {
    case "Literal":
      return node.value;
    case "ArrayLiteral":
      return node.elements.map((el) => evalNode(el, env));
    case "IdentifierPath":
      return resolvePath(env, node.segments);
    case "UnaryOp": {
      const val = evalNode(node.operand, env);
      return node.operator === "!" ? !Boolean(val) : -Number(val);
    }
    case "BinaryOp": {
      if (node.operator === "&&") {
        return Boolean(evalNode(node.left, env)) && Boolean(evalNode(node.right, env));
      }
      if (node.operator === "||") {
        return Boolean(evalNode(node.left, env)) || Boolean(evalNode(node.right, env));
      }
      const l = evalNode(node.left, env);
      const r = evalNode(node.right, env);
      switch (node.operator) {
        case "===":
        case "==":
          return l === r;
        case "!==":
        case "!=":
          return l !== r;
        case "<":
          return Number(l) < Number(r);
        case "<=":
          return Number(l) <= Number(r);
        case ">":
          return Number(l) > Number(r);
        case ">=":
          return Number(l) >= Number(r);
        case "+":
          return Number(l) + Number(r);
        case "-":
          return Number(l) - Number(r);
        case "*":
          return Number(l) * Number(r);
        case "/": {
          const denom = Number(r);
          return denom === 0 ? 0 : Number(l) / denom;
        }
        case "in":
          if (Array.isArray(r)) return r.includes(l);
          if (typeof r === "string" && typeof l === "string") return r.includes(l);
          return false;
      }
    }
  }
}

export interface AstEvaluationOutcome {
  passed: boolean;
  value: unknown;
  nodeCount: number;
  ast: AstNode;
}

export interface AstValidationOutcome {
  valid: boolean;
  nodeCount: number;
  error?: string;
  ast?: AstNode;
}

export function validatePolicyAstExpression(expression: string): AstValidationOutcome {
  try {
    const ast = parsePolicyAst(expression);
    return { valid: true, nodeCount: countNodes(ast), ast };
  } catch (err) {
    return {
      valid: false,
      nodeCount: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function evaluatePolicyAst(
  expression: string,
  env: Record<string, unknown>
): AstEvaluationOutcome {
  const ast = parsePolicyAst(expression);
  const value = evalNode(ast, env);
  return {
    passed: Boolean(value),
    value,
    nodeCount: countNodes(ast),
    ast,
  };
}
