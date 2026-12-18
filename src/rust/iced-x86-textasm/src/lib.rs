// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

//! Text assembler for x86-64 on top of iced-x86.
//!
//! It reads the syntax of iced's Intel formatter and is tolerant of the usual layout differences
//! (Capstone/MASM: spaces, optional `ptr`, `0x10`/`10h`, `movabs`, `st(0)`, `{rn-sae}` as an operand, ...).
//!
//! All tables come from iced itself: [`OpCodeInfo`] gives the operand kinds of every [`Code`], the
//! formatters give the spellings of mnemonics, registers and pseudo-ops. A line is matched against every
//! code of its mnemonic, each match is encoded, and the shortest encoding wins (imm8 before imm32,
//! rel8 before rel32, VEX before EVEX).
//!
//! [`OpCodeInfo`]: iced_x86::OpCodeInfo

use iced_x86::{
	BlockEncoder, BlockEncoderOptions, CC_a, CC_ae, CC_b, CC_be, CC_e, CC_g, CC_ge, CC_l, CC_le, CC_ne, CC_np, CC_p, Code, CodeSize, DecoderOptions,
	Encoder, EncodingKind, FormatMnemonicOptions, Formatter, Instruction, InstructionBlock, IntelFormatter, MasmFormatter, MemorySize, NasmFormatter,
	OpCodeOperandKind as K, OpKind, Register, RoundingControl,
};
use std::collections::HashMap;
use std::fmt;

/// An error of one line
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsmError {
	/// 1-based line number (statements separated by `;` share their line), 0 if the error isn't tied to a line
	pub line: u32,
	pub message: String,
}

impl fmt::Display for AsmError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "line {}: {}", self.line, self.message)
	}
}

impl std::error::Error for AsmError {}

/// The bytes of one line, see [`TextAssembler::assemble_lines()`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineInfo {
	/// 1-based line number (like [`AsmError::line`])
	pub line: u32,
	/// Address of the first byte
	pub address: u64,
	/// Number of bytes (all statements of the line)
	pub size: u32,
}

// Why one candidate failed. The message of the candidate that got furthest (highest rank) is reported.
struct Fail {
	rank: u32,
	msg: String,
}

fn fail<T>(msg: impl Into<String>) -> Result<T, Fail> {
	Err(Fail { rank: 0, msg: msg.into() })
}

#[derive(Debug, Clone)]
enum Op {
	Reg(Register),
	Mem(Mem),
	Imm(i128),
	Label(String),
}

#[derive(Debug, Clone, Default)]
struct Mem {
	size: Option<&'static [usize]>,
	seg: Register,
	base: Register,
	index: Register,
	scale: u32,
	displ: i128,
	label: Option<String>,
}

// A statement: an instruction or the bytes of db/dw/dd/dq
enum Stmt {
	Code(Line),
	Data(Vec<u8>),
}

#[derive(Debug, Clone, Default)]
struct Line {
	lock: bool,
	repe: bool,
	repne: bool,
	xacquire: bool,
	xrelease: bool,
	notrack: bool,
	addr32: bool,
	data16: bool,
	data64: bool,
	far: bool,
	seg_prefix: Register,
	mnemonic: String,
	ops: Vec<Op>,
	mask: Register,
	zeroing: bool,
	bcst: Option<usize>, // Some(0): MASM "bcst" without a count
	rc: RoundingControl,
	sae: bool,
}

// mnemonic text -> (code, immediate of a pseudo-op such as cmpeqps)
type Table = HashMap<String, Vec<(Code, Option<u8>)>>;

/// Assembles x86-64 code from text
pub struct TextAssembler {
	mnemonics: Table,
	regs: HashMap<String, Register>,
	symbols: HashMap<String, u64>,
}

impl TextAssembler {
	/// Creates the assembler (builds its tables, a few ms). Only `bitness` 64 is supported.
	pub fn new(bitness: u32) -> Result<Self, AsmError> {
		if bitness != 64 {
			return Err(AsmError { line: 0, message: format!("bitness {bitness} isn't supported, only 64") });
		}
		let mut fmts = formatters();
		let mut regs = HashMap::new();
		for r in Register::values().filter(|&r| r != Register::None) {
			for f in fmts.iter_mut() {
				regs.entry(f.format_register(r).to_ascii_lowercase()).or_insert(r);
			}
			regs.entry(format!("{r:?}").to_ascii_lowercase()).or_insert(r); // r8l, st0, ...
		}
		regs.insert("st".into(), Register::ST0);
		for i in 0..8 {
			regs.insert(format!("st({i})"), Register::ST0 + i);
		}
		for i in 8..16 {
			regs.insert(format!("r{i}b"), Register::R8L + (i - 8));
		}

		fn add(m: &mut Table, name: String, e: (Code, Option<u8>)) {
			let v = m.entry(name).or_default();
			if !v.contains(&e) {
				v.push(e);
			}
		}
		let mut mnemonics = Table::new();
		let mut secondary = Table::new(); // MASM/NASM spellings
		let mut no_pseudo = IntelFormatter::new();
		no_pseudo.options_mut().set_use_pseudo_ops(false);
		let mut out = String::new();
		for code in Code::values() {
			let oc = code.op_code();
			if !oc.is_instruction() || !oc.mode64() || oc.decoder_option() == DecoderOptions::KNC || oc.encoding() == EncodingKind::MVEX {
				continue;
			}
			add(&mut mnemonics, format!("{:?}", oc.mnemonic()).to_ascii_lowercase(), (code, None));
			let mut ins = sample(code);
			for (i, f) in fmts.iter_mut().enumerate() {
				out.clear();
				f.format_mnemonic_options(&ins, &mut out, FormatMnemonicOptions::NO_PREFIXES);
				add(if i < INTEL_FORMATTERS { &mut mnemonics } else { &mut secondary }, out.clone(), (code, None));
			}
			// Pseudo-ops (cmpeqps, vpcmpltud, pclmullqlqdq, ...): the mnemonic depends on the last imm8
			let n = oc.op_count();
			if n > 0 && oc.op_kind(n - 1) == K::imm8 {
				let mut base = String::new();
				no_pseudo.format_mnemonic_options(&ins, &mut base, FormatMnemonicOptions::NO_PREFIXES);
				for v in 0..=255u8 {
					ins.set_immediate8(v);
					out.clear();
					fmts[0].format_mnemonic_options(&ins, &mut out, FormatMnemonicOptions::NO_PREFIXES);
					if out != base {
						add(&mut mnemonics, out.clone(), (code, Some(v)));
					}
				}
			}
		}
		// MASM/NASM names only where Intel doesn't know the name (pushf is 16-bit in Intel/Capstone, 64-bit in MASM)
		for (k, v) in secondary {
			mnemonics.entry(k).or_insert(v);
		}
		for (alias, real) in [("movabs", "mov"), ("sal", "shl"), ("int1", "icebp"), ("xlat", "xlatb")] {
			if let Some(v) = mnemonics.get(real).cloned() {
				for e in v {
					add(&mut mnemonics, alias.into(), e);
				}
			}
		}
		Ok(TextAssembler { mnemonics, regs, symbols: HashMap::new() })
	}

	/// Defines a symbol (an absolute address) that [`assemble()`] resolves like a label, e.g. a jump target
	/// in the code that's patched. Returns `false` if `name` isn't an identifier or is a register name.
	///
	/// [`assemble()`]: TextAssembler::assemble
	pub fn define_symbol(&mut self, name: &str, value: u64) -> bool {
		let name = name.trim().to_ascii_lowercase();
		if !is_ident(&name) || self.regs.contains_key(&name) {
			return false;
		}
		self.symbols.insert(name, value);
		true
	}

	/// Assembles one instruction at `ip`. `[rip+x]` is allowed here (x is relative to the next instruction).
	pub fn assemble_line(&self, text: &str, ip: u64) -> Result<(Vec<u8>, Instruction), AsmError> {
		let to_err = |f: Fail| AsmError { line: 1, message: f.msg };
		let line = self.parse(text).map_err(to_err)?;
		let (ins, rip_rel) = self.select(&line, ip).map_err(to_err)?;
		let bytes = encode(&ins, rip_rel, ip).map_err(|message| AsmError { line: 1, message })?;
		Ok((bytes, ins))
	}

	/// Assembles a block at `ip`: statements are separated by line breaks or `;`, `//` starts a comment,
	/// `name:` defines a label. Branches and `[label]` may use labels and symbols, the [`BlockEncoder`] picks
	/// the branch sizes. Returns all errors, one or more per line, sorted by line.
	///
	/// - `db`/`dw`/`dd`/`dq` emit data: numbers, symbols, floats (`dd 1.5` single, `dq 1.5` double) and strings
	///   (`db "text", 0` the bytes, `dw "text"` UTF-16)
	/// - `@@:` is an anonymous label, `@b`/`@f` refer to the one before/after
	/// - `times 3 nop` repeats a statement, `nop:3` is `times 3 nop`
	pub fn assemble(&self, text: &str, ip: u64) -> Result<Vec<u8>, Vec<AsmError>> {
		self.assemble_lines(text, ip).map(|(bytes, _)| bytes)
	}

	/// Like [`assemble()`], also returns address and size of the bytes of each line that has code, in line order
	/// (lines without code, e.g. labels or comments, are left out).
	///
	/// [`assemble()`]: TextAssembler::assemble
	pub fn assemble_lines(&self, text: &str, ip: u64) -> Result<(Vec<u8>, Vec<LineInfo>), Vec<AsmError>> {
		// Pass 1: parse, collect the labels. Line numbers count line breaks, `;` statements share their line
		let (stmts, mut errors) = statements(text);
		let mut error = |line: usize, message: String| errors.push(AsmError { line: line as u32, message });
		let mut items: Vec<(usize, Option<String>, Option<Stmt>)> = Vec::new(); // (line, label, statement)
		for (no, stmt) in &stmts {
			let no = *no;
			let mut s = stmt.trim();
			let mut label = None;
			if let Some(p) = s.find(':') {
				let name = s[..p].trim().to_ascii_lowercase();
				if is_ident(&name) && !self.regs.contains_key(&name) {
					label = Some(name);
					s = s[p + 1..].trim();
				}
			}
			if s.is_empty() {
				items.push((no, label, None));
				continue;
			}
			match self.parse_stmt(s) {
				Ok(st) => items.push((no, label, Some(st))),
				Err(f) => error(no, f.msg),
			}
		}
		// A label is the virtual IP of the next instruction, the BlockEncoder relocates it
		const VBASE: u64 = 0xFFFF_F000_0000_0000;
		let mut labels = HashMap::new();
		let mut count = 0u64;
		for (no, label, l) in &items {
			if let Some(n) = label {
				if self.symbols.contains_key(n) {
					error(*no, format!("label '{n}' is already defined as a symbol"));
				} else if labels.insert(n.clone(), VBASE + count).is_some() {
					error(*no, format!("label '{n}' is defined twice"));
				}
			}
			count += match l {
				Some(Stmt::Code(_)) => 1,
				Some(Stmt::Data(d)) => d.chunks(16).count() as u64,
				None => 0,
			};
		}
		// Pass 2: pick the codes. `est` is the estimated real address (for the range heuristics)
		let mut instrs = Vec::new();
		let mut src = Vec::new(); // line of each instruction
		let mut i = 0u64;
		let mut est = ip;
		for (no, _, st) in items {
			let mut l = match st {
				None => continue,
				Some(Stmt::Data(d)) => {
					for c in d.chunks(16) {
						if let Ok(mut ins) = Instruction::with_declare_byte(c) {
							ins.set_ip(VBASE + i);
							i += 1;
							est += c.len() as u64;
							instrs.push(ins);
							src.push(no as u32);
						}
					}
					continue;
				}
				Some(Stmt::Code(l)) => l,
			};
			let vip = VBASE + i;
			i += 1;
			let mut uses_label = false;
			let mut unknown = None;
			for op in l.ops.iter_mut() {
				match op {
					Op::Label(n) => match (labels.get(n), self.symbols.get(n)) {
						(Some(&a), _) => {
							*op = Op::Imm(a as i128);
							uses_label = true;
						}
						(None, Some(&a)) => *op = Op::Imm(a as i128),
						(None, None) => unknown = Some(n.clone()),
					},
					Op::Mem(m) => {
						if let Some(n) = m.label.take() {
							match (labels.get(&n), self.symbols.get(&n)) {
								(Some(&a), _) => {
									m.displ += a as i128;
									uses_label = true;
								}
								(None, Some(&a)) => m.displ += a as i128,
								(None, None) => unknown = Some(n),
							}
						}
					}
					_ => {}
				}
			}
			if let Some(n) = unknown {
				error(no, format!("unknown identifier '{n}'"));
				continue;
			}
			// Label references: matched at the virtual IP (in range), the BlockEncoder relocates them
			let at = if uses_label { vip } else { est };
			match self.select(&l, at) {
				Ok((_, Some(_))) => error(no, "[rip+x] isn't supported in a block, use a label or an absolute address".to_string()),
				Ok((mut ins, None)) => {
					est += encode(&ins, None, at).map_or(0, |b| b.len() as u64);
					ins.set_ip(vip);
					instrs.push(ins);
					src.push(no as u32);
				}
				Err(f) => error(no, f.msg),
			}
		}
		if !errors.is_empty() {
			errors.sort_by_key(|e| e.line);
			return Err(errors);
		}
		let r = BlockEncoder::encode(64, InstructionBlock::new(&instrs, ip), BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
			.map_err(|e| vec![AsmError { line: 0, message: format!("BlockEncoder: {e}") }])?;
		// Offsets are relative to `ip` and ascending, u32::MAX: instruction removed
		let offsets = &r.new_instruction_offsets;
		let mut lines: Vec<LineInfo> = Vec::new();
		for (k, &offset) in offsets.iter().enumerate() {
			if offset == u32::MAX {
				continue;
			}
			let end = offsets[k + 1..].iter().copied().find(|&o| o != u32::MAX).unwrap_or(r.code_buffer.len() as u32);
			match lines.last_mut() {
				Some(l) if l.line == src[k] => l.size += end - offset,
				_ => lines.push(LineInfo { line: src[k], address: ip.wrapping_add(offset as u64), size: end - offset }),
			}
		}
		Ok((r.code_buffer, lines))
	}

	// ---------------------------------------------------------------- Parser

	fn parse_stmt(&self, s: &str) -> Result<Stmt, Fail> {
		let (word, args) = match s.find(char::is_whitespace) {
			Some(p) => (&s[..p], &s[p..]),
			None => (s, ""),
		};
		let size = match word.to_ascii_lowercase().as_str() {
			"db" => 1,
			"dw" => 2,
			"dd" => 4,
			"dq" => 8,
			_ => return self.parse(s).map(Stmt::Code),
		};
		self.parse_data(size, args).map(Stmt::Data)
	}

	// db/dw/dd/dq: numbers, symbols, floats (dd, dq), strings (db: the bytes, dw: UTF-16)
	fn parse_data(&self, size: usize, args: &str) -> Result<Vec<u8>, Fail> {
		if args.trim().is_empty() {
			return fail("no values");
		}
		let mut out = Vec::new();
		for v in split_data(args) {
			let v = v.trim();
			let lower = v.to_ascii_lowercase();
			let b = v.as_bytes();
			if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
				let text = &v[1..v.len() - 1];
				match size {
					1 => out.extend_from_slice(text.as_bytes()),
					2 => text.encode_utf16().for_each(|u| out.extend_from_slice(&u.to_le_bytes())),
					_ => return fail(format!("strings only in db and dw: {v}")),
				}
				continue;
			}
			let n = match (parse_num(&lower), self.symbols.get(&lower)) {
				(Some(n), _) => n,
				(None, Some(&s)) => s as i128,
				(None, None) => {
					if let Ok(f) = v.parse::<f64>() {
						match size {
							4 => out.extend_from_slice(&(f as f32).to_bits().to_le_bytes()),
							8 => out.extend_from_slice(&f.to_bits().to_le_bytes()),
							_ => return fail(format!("floats only in dd and dq: {v}")),
						}
						continue;
					}
					if is_ident(&lower) {
						return fail(format!("unknown symbol '{v}' (data can't use labels)"));
					}
					return fail(format!("invalid value '{v}'"));
				}
			};
			let bits = size as u32 * 8;
			if !(-(1i128 << (bits - 1))..=(1i128 << bits) - 1).contains(&n) {
				return fail(format!("{v} doesn't fit in {size} byte(s)"));
			}
			out.extend_from_slice(&(n as u64).to_le_bytes()[..size]);
		}
		Ok(out)
	}

	fn parse(&self, text: &str) -> Result<Line, Fail> {
		let text = text.trim().to_ascii_lowercase();
		let mut l = Line::default();
		let mut rest = text.as_str();
		loop {
			let (word, tail) = match rest.find(char::is_whitespace) {
				Some(p) => (&rest[..p], rest[p..].trim_start()),
				None => (rest, ""),
			};
			match word {
				"lock" => l.lock = true,
				"rep" | "repe" | "repz" => l.repe = true,
				"repne" | "repnz" | "bnd" => l.repne = true,
				"xacquire" => l.xacquire = true,
				"xrelease" => l.xrelease = true,
				"notrack" => l.notrack = true,
				"addr32" | "a32" => l.addr32 = true,
				"data16" | "o16" => l.data16 = true,
				"data64" | "o64" | "rex.w" => l.data64 = true,
				"hnt" | "hint-not-taken" | "pn" => l.seg_prefix = Register::CS,
				"ht" | "hint-taken" | "pt" => l.seg_prefix = Register::DS,
				"es" | "cs" | "ss" | "ds" | "fs" | "gs" if !tail.is_empty() => l.seg_prefix = self.regs[word],
				_ => {
					l.mnemonic = word.to_string();
					rest = tail;
					break;
				}
			}
			rest = tail;
			if rest.is_empty() {
				return fail("prefixes without an instruction");
			}
		}
		if l.mnemonic.is_empty() {
			return fail("empty line");
		}
		for part in split_operands(rest) {
			let part = part.trim();
			if part.is_empty() {
				return fail("empty operand");
			}
			if let Some(op) = self.parse_operand(part, &mut l)? {
				l.ops.push(op);
			}
		}
		if l.far && l.mnemonic == "ret" {
			l.mnemonic = "retf".into();
		}
		Ok(l)
	}

	fn parse_operand(&self, s: &str, l: &mut Line) -> Result<Option<Op>, Fail> {
		// Decorators {k1}{z}{1to16}{rn-sae}{sae} anywhere in the operand (they belong to the instruction)
		let mut core = String::new();
		let mut rest = s;
		while let Some(p) = rest.find('{') {
			core.push_str(&rest[..p]);
			let Some(q) = rest[p..].find('}') else { return fail(format!("'{{' without '}}' in '{s}'")) };
			let d = rest[p + 1..p + q].trim();
			match d {
				"z" => l.zeroing = true,
				"sae" => l.sae = true,
				"rn-sae" | "rne-sae" => l.rc = RoundingControl::RoundToNearest,
				"rd-sae" => l.rc = RoundingControl::RoundDown,
				"ru-sae" => l.rc = RoundingControl::RoundUp,
				"rz-sae" => l.rc = RoundingControl::RoundTowardZero,
				_ if d.starts_with("1to") => match d[3..].parse() {
					Ok(n) => l.bcst = Some(n),
					Err(_) => return fail(format!("invalid broadcast {{{d}}}")),
				},
				_ => match self.regs.get(d) {
					Some(&r) if r.is_k() => l.mask = r,
					_ => return fail(format!("unknown decorator {{{d}}}")),
				},
			}
			rest = &rest[p + q + 1..];
		}
		core.push_str(rest);
		let s = core.trim();
		if s.is_empty() {
			return Ok(None); // Capstone writes {sae}/{rn-sae} as an operand of its own
		}
		if let Some(p) = s.find('[') {
			let m = self.parse_mem(&s[..p], &s[p..], l)?;
			return Ok(Some(Op::Mem(m)));
		}
		if s == "far" {
			l.far = true;
			return Ok(None);
		}
		if let Some(r) = s.strip_prefix("far ") {
			l.far = true;
			return self.parse_operand(r, l);
		}
		// Branch size hints don't matter, the shortest branch that reaches the target is used
		let s = s.strip_prefix("short ").or_else(|| s.strip_prefix("near ptr ")).or_else(|| s.strip_prefix("near ")).unwrap_or(s).trim();
		if let Some(&r) = self.regs.get(&s.replace(' ', "")) {
			return Ok(Some(Op::Reg(r)));
		}
		if let Some(v) = parse_num(s) {
			return Ok(Some(Op::Imm(v)));
		}
		if is_ident(s) {
			return Ok(Some(Op::Label(s.to_string())));
		}
		fail(format!("invalid operand '{s}'"))
	}

	fn parse_mem(&self, pre: &str, brackets: &str, l: &mut Line) -> Result<Mem, Fail> {
		let mut m = Mem { scale: 1, ..Default::default() };
		// Before '[': [size] [ptr] [seg:]
		let mut pre = pre.trim().to_string();
		if let Some(p) = pre.rfind(':') {
			let seg = pre[..p].split_whitespace().last().unwrap_or("").to_string();
			match self.regs.get(&seg) {
				Some(&r) if r.is_segment_register() => m.seg = r,
				_ => return fail(format!("unknown segment '{seg}'")),
			}
			pre.truncate(pre[..p].rfind(&seg).unwrap_or(0));
		}
		for w in pre.split_whitespace() {
			match w {
				"ptr" => {}
				"far" => l.far = true,
				"bcst" => {
					l.bcst.get_or_insert(0); // MASM: "dword bcst [rax]", the count follows from the code
				}
				_ => match mem_size_keyword(w) {
					Some(s) => m.size = Some(s),
					None => return fail(format!("unknown size '{w}'")),
				},
			}
		}
		let Some(close) = brackets.find(']') else { return fail("missing ']'") };
		if !brackets[close + 1..].trim().is_empty() {
			return fail(format!("text after ']': '{}'", &brackets[close + 1..]));
		}
		let mut inner = brackets[1..close].replace(' ', "");
		// NASM style [fs:rax]
		if let Some(p) = inner.find(':') {
			match self.regs.get(&inner[..p]) {
				Some(&r) if r.is_segment_register() => m.seg = r,
				_ => return fail(format!("unknown segment in '[{inner}]'")),
			}
			inner = inner[p + 1..].to_string();
		}
		let mut terms = Vec::new();
		let mut start = 0;
		for (i, c) in inner.char_indices().skip(1) {
			if c == '+' || c == '-' {
				terms.push(&inner[start..i]);
				start = i;
			}
		}
		terms.push(&inner[start..]);
		for t in terms {
			let (neg, t) = match t.as_bytes().first() {
				Some(b'-') => (true, &t[1..]),
				Some(b'+') => (false, &t[1..]),
				_ => (false, t),
			};
			if let Some((a, c)) = t.split_once('*') {
				let (r, sc) = match (self.regs.get(a), self.regs.get(c)) {
					(Some(&r), None) => (r, c),
					(None, Some(&r)) => (r, a),
					_ => return fail(format!("invalid scaled index '{t}'")),
				};
				if neg || m.index != Register::None {
					return fail(format!("invalid index '{t}'"));
				}
				m.index = r;
				m.scale = match parse_num(sc) {
					Some(v @ (1 | 2 | 4 | 8)) => v as u32,
					_ => return fail(format!("invalid scale '{sc}', must be 1, 2, 4 or 8")),
				};
			} else if let Some(&r) = self.regs.get(t) {
				if neg {
					return fail(format!("a register can't be subtracted: '-{t}'"));
				}
				if m.base == Register::None && !r.is_vector_register() {
					m.base = r;
				} else if m.index == Register::None {
					m.index = r;
				} else {
					return fail(format!("too many registers in '[{inner}]'"));
				}
			} else if let Some(v) = parse_num(t) {
				m.displ += if neg { -v } else { v };
			} else if is_ident(t) && !neg && m.label.is_none() {
				m.label = Some(t.to_string());
			} else {
				return fail(format!("invalid term '{t}' in '[{inner}]'"));
			}
		}
		Ok(m)
	}

	// ---------------------------------------------------------------- Matcher

	// Returns the instruction of the shortest encoding and, for [rip+x], the displacement x (the target
	// depends on the instruction length, see encode())
	fn select(&self, l: &Line, ip: u64) -> Result<(Instruction, Option<i128>), Fail> {
		let Some(cands) = self.mnemonics.get(&l.mnemonic) else { return fail(format!("unknown instruction '{}'", l.mnemonic)) };
		let mut best: Option<((bool, usize), Instruction, Option<i128>)> = None;
		let unsized_mem = l.ops.iter().any(|o| matches!(o, Op::Mem(m) if m.size.is_none()));
		let mut mem_sizes: Vec<usize> = Vec::new();
		let mut first_err: Option<Fail> = None;
		for &(code, pseudo) in cands {
			for v in variants(code, pseudo, l) {
				let r = self.build(code, &v, ip).and_then(|(ins, rr)| {
					encode(&ins, rr, ip).map(|b| (ins, rr, b.len())).map_err(|m| Fail { rank: 100, msg: format!("{code:?}: {m}") })
				});
				match r {
					Ok((ins, rr, len)) => {
						let oc = code.op_code();
						// Codes that only exist with a decoder option (Cyrix, UMOV, ...) are a fallback
						let key = (oc.decoder_option() != DecoderOptions::NONE, len);
						let ms = oc.memory_size().size();
						// nop [rax] doesn't access memory: its size doesn't matter
						if unsized_mem && ms != 0 && !key.0 && !oc.is_nop() && !oc.is_reserved_nop() && !mem_sizes.contains(&ms) {
							mem_sizes.push(ms);
						}
						if best.as_ref().is_none_or(|(k, _, _)| key < *k) {
							best = Some((key, ins, rr));
						}
					}
					Err(e) => {
						if first_err.as_ref().is_none_or(|o| e.rank > o.rank) {
							first_err = Some(e);
						}
					}
				}
			}
		}
		if mem_sizes.len() > 1 {
			mem_sizes.sort_unstable();
			return fail(format!("ambiguous memory size ({mem_sizes:?} bytes possible), add e.g. 'dword ptr'"));
		}
		match best {
			Some((_, ins, rr)) => Ok((ins, rr)),
			None => Err(first_err.unwrap_or(Fail { rank: 0, msg: format!("{}: no matching operand form", l.mnemonic) })),
		}
	}

	fn build(&self, code: Code, l: &Line, ip: u64) -> Result<(Instruction, Option<i128>), Fail> {
		let oc = code.op_code();
		let ops = &l.ops;
		let mnemonic = &l.mnemonic;
		let nomatch = |rank: u32, why: &str| Err(Fail { rank, msg: format!("{mnemonic}: {why}") });
		let nomatch_at = |i: usize, why: &str, range: bool| {
			Err(Fail { rank: 10 + 2 * i as u32 + range as u32, msg: format!("{mnemonic}: operand {}: {why}", i + 1) })
		};
		let kinds: Vec<K> = (0..oc.op_count()).map(|i| oc.op_kind(i)).collect();
		if kinds.len() != ops.len() {
			return nomatch(1, "wrong number of operands");
		}
		if (l.mask != Register::None && !oc.can_use_op_mask_register())
			|| (l.mask == Register::None && oc.require_op_mask_register())
			|| (l.zeroing && !oc.can_use_zeroing_masking())
			|| (l.rc != RoundingControl::None && !oc.can_use_rounding_control())
			|| (l.sae && !oc.can_suppress_all_exceptions())
			|| (l.bcst.is_some() && !oc.can_broadcast())
		{
			return nomatch(5, "decorator ({k}, {z}, {1toN}, {er}, {sae}) not supported here");
		}
		// The 16-bit operand size only if the text shows it (data16, a 16-bit register, a size) and there's an alternative
		let alt = |want16: bool| {
			self.mnemonics[mnemonic].iter().any(|&(c, _)| (c.op_code().operand_size() == 16) == want16 && c.op_code().op_count() == oc.op_count())
		};
		let size16 = oc.operand_size() == 16;
		let evidence16 = l.data16
			|| ops.iter().any(|o| match o {
				Op::Reg(r) => r.is_gpr16(),
				Op::Mem(m) => m.size.is_some(), // an explicit size selects the code anyway
				_ => false,
			});
		if size16 && !evidence16 && alt(false) {
			return nomatch(5, "the 16-bit form needs data16");
		}
		if l.data16 && !size16 && alt(true) {
			return nomatch(5, "data16 needs the 16-bit form");
		}
		if l.data64 && oc.operand_size() != 64 && self.mnemonics[mnemonic].iter().any(|&(c, _)| c.op_code().operand_size() == 64) {
			return nomatch(5, "data64/rex.w needs the 64-bit form");
		}
		let far_mem = matches!(oc.memory_size(), MemorySize::SegPtr16 | MemorySize::SegPtr32 | MemorySize::SegPtr64);
		let far_ret = matches!(code, Code::Retfw | Code::Retfd | Code::Retfq | Code::Retfw_imm16 | Code::Retfd_imm16 | Code::Retfq_imm16);
		if l.far != (far_mem || far_ret) && matches!(mnemonic.as_str(), "retf" | "call" | "jmp") {
			return nomatch(5, "far/near doesn't match");
		}
		if l.addr32 && oc.address_size() == 64 {
			return nomatch(5, "addr32 doesn't match");
		}

		let mut ins = Instruction::default();
		ins.set_code(code);
		ins.set_code_size(CodeSize::Code64);
		let mut rip_rel = None;

		for (i, (&k, op)) in kinds.iter().zip(ops).enumerate() {
			let n = i as u32;
			let branch = match k {
				K::br64_1 | K::br64_4 | K::xbegin_2 | K::xbegin_4 => Some((OpKind::NearBranch64, u64::MAX as i128)),
				K::br32_1 | K::br32_4 => Some((OpKind::NearBranch32, u32::MAX as i128)),
				K::br16_1 | K::br16_2 => Some((OpKind::NearBranch16, u16::MAX as i128)),
				_ => None,
			};
			if let Some((bk, max)) = branch {
				match *op {
					Op::Imm(t) if (0..=max).contains(&t) => {
						ins.set_op_kind(n, bk);
						match bk {
							OpKind::NearBranch64 => ins.set_near_branch64(t as u64),
							OpKind::NearBranch32 => ins.set_near_branch32(t as u32),
							_ => ins.set_near_branch16(t as u16),
						}
						continue;
					}
					_ => return nomatch_at(i, "branch target expected", false),
				}
			}
			match op {
				Op::Reg(r) => {
					if !reg_ok(k, *r) {
						return nomatch_at(i, "invalid register", false);
					}
					ins.set_op_kind(n, OpKind::Register);
					ins.set_op_register(n, *r);
				}
				&Op::Imm(v) => {
					let Some(kind) = imm_op_kind(&kinds, i) else { return nomatch_at(i, "immediate not allowed", false) };
					let ok = match k {
						K::imm8 => (-128..=255).contains(&v),
						K::imm8_const_1 => v == 1,
						K::imm4_m2z => (0..=15).contains(&v),
						K::imm8sex16 => sign_extended(v, 8, 16),
						K::imm8sex32 => sign_extended(v, 8, 32),
						K::imm8sex64 => sign_extended(v, 8, 64),
						K::imm16 => (-0x8000..=0xFFFF).contains(&v),
						K::imm32 => (-0x8000_0000..=0xFFFF_FFFF).contains(&v),
						K::imm32sex64 => sign_extended(v, 32, 64),
						_ => (i64::MIN as i128..=u64::MAX as i128).contains(&v), // imm64
					};
					if !ok {
						return nomatch_at(i, "immediate out of range", true);
					}
					ins.set_op_kind(n, kind);
					if let Err(e) = ins.try_set_immediate_u64(n, v as u64) {
						return Err(Fail { rank: 100, msg: e.to_string() });
					}
				}
				Op::Label(name) => return nomatch_at(i, &format!("unknown identifier '{name}'"), false),
				Op::Mem(m) => {
					if let Some(name) = &m.label {
						return nomatch_at(i, &format!("unknown identifier '{name}'"), false);
					}
					if let Some(sz) = m.size {
						let want = if l.bcst.is_some() { oc.broadcast_memory_size().size() } else { oc.memory_size().size() };
						if want != 0 && !sz.contains(&want) {
							return nomatch_at(i, "memory size doesn't match", false);
						}
					}
					if let Some(nb) = l.bcst.filter(|&n| n != 0) {
						if oc.memory_size().size() / oc.broadcast_memory_size().size().max(1) != nb {
							return nomatch_at(i, "broadcast count doesn't match", false);
						}
					}
					if let Err(why) = self.set_mem(&mut ins, n, k, m, l, ip, &mut rip_rel) {
						return nomatch_at(i, why, false);
					}
				}
			}
		}
		if l.lock {
			ins.set_has_lock_prefix(true);
		}
		if l.repe {
			ins.set_has_repe_prefix(true);
		}
		if l.repne {
			ins.set_has_repne_prefix(true);
		}
		if l.xacquire {
			ins.set_has_xacquire_prefix(true);
		}
		if l.xrelease {
			ins.set_has_xrelease_prefix(true);
		}
		if l.notrack {
			ins.set_segment_prefix(Register::DS);
		}
		if l.seg_prefix != Register::None {
			ins.set_segment_prefix(l.seg_prefix);
		}
		ins.set_op_mask(l.mask);
		ins.set_zeroing_masking(l.zeroing);
		ins.set_rounding_control(l.rc);
		ins.set_suppress_all_exceptions(l.sae);
		ins.set_is_broadcast(l.bcst.is_some());
		Ok((ins, rip_rel))
	}

	#[allow(clippy::too_many_arguments)]
	fn set_mem(&self, ins: &mut Instruction, n: u32, k: K, m: &Mem, l: &Line, ip: u64, rip_rel: &mut Option<i128>) -> Result<(), &'static str> {
		match k {
			K::seg_rSI | K::es_rDI | K::seg_rDI | K::seg_rBX_al => {
				let (r64, r32) = match k {
					K::seg_rSI => (Register::RSI, Register::ESI),
					K::seg_rBX_al => (Register::RBX, Register::EBX),
					_ => (Register::RDI, Register::EDI),
				};
				let a32 = match m.base {
					b if b == r64 => false,
					b if b == r32 => true,
					_ => return Err("string operand expected"),
				};
				if m.displ != 0 || (m.index != Register::None && !(k == K::seg_rBX_al && m.index == Register::AL)) {
					return Err("string operand expected");
				}
				if k == K::es_rDI && m.seg != Register::None && m.seg != Register::ES {
					return Err("this string operand always uses es");
				}
				let kind = match (k, a32) {
					(K::seg_rSI, false) => OpKind::MemorySegRSI,
					(K::seg_rSI, true) => OpKind::MemorySegESI,
					(K::es_rDI, false) => OpKind::MemoryESRDI,
					(K::es_rDI, true) => OpKind::MemoryESEDI,
					(K::seg_rDI, false) => OpKind::MemorySegRDI,
					(K::seg_rDI, true) => OpKind::MemorySegEDI,
					_ => {
						// xlatb: iced keeps [rbx+al] as a normal memory operand
						ins.set_memory_base(if a32 { r32 } else { r64 });
						ins.set_memory_index(Register::AL);
						ins.set_memory_index_scale(1);
						OpKind::Memory
					}
				};
				ins.set_op_kind(n, kind);
				if k != K::es_rDI && m.seg != Register::None {
					ins.set_segment_prefix(m.seg);
				}
			}
			K::mem_offs => {
				if m.base != Register::None || m.index != Register::None {
					return Err("absolute address expected");
				}
				ins.set_op_kind(n, OpKind::Memory);
				ins.set_memory_displ_size(if l.addr32 { 4 } else { 8 });
				ins.set_memory_displacement64(m.displ as u64);
				ins.set_segment_prefix(m.seg);
			}
			K::mem
			| K::mem_mpx
			| K::mem_mib
			| K::sibmem
			| K::mem_vsib32x
			| K::mem_vsib64x
			| K::mem_vsib32y
			| K::mem_vsib64y
			| K::mem_vsib32z
			| K::mem_vsib64z
			| K::r8_or_mem
			| K::r16_or_mem
			| K::r32_or_mem
			| K::r32_or_mem_mpx
			| K::r64_or_mem
			| K::r64_or_mem_mpx
			| K::mm_or_mem
			| K::xmm_or_mem
			| K::ymm_or_mem
			| K::zmm_or_mem
			| K::bnd_or_mem_mpx
			| K::k_or_mem => {
				let vsib_ok = match k {
					K::mem_vsib32x | K::mem_vsib64x => m.index.is_xmm(),
					K::mem_vsib32y | K::mem_vsib64y => m.index.is_ymm(),
					K::mem_vsib32z | K::mem_vsib64z => m.index.is_zmm(),
					_ => !m.index.is_vector_register(),
				};
				if !vsib_ok {
					return Err("invalid index register");
				}
				ins.set_op_kind(n, OpKind::Memory);
				ins.set_memory_base(m.base);
				ins.set_memory_index(m.index);
				ins.set_memory_index_scale(m.scale);
				ins.set_segment_prefix(m.seg);
				if m.base == Register::RIP || m.base == Register::EIP {
					// [rip+d]: target = next IP + d, known after encoding
					ins.set_memory_displ_size(if m.base == Register::RIP { 8 } else { 4 });
					*rip_rel = Some(m.displ);
				} else if m.base == Register::None && m.index == Register::None {
					// Absolute address: within +-2GB of the IP rip-relative (that's how iced shows them), else [disp32]
					let a = m.displ as i64 as i128 & u64::MAX as i128;
					// The instruction length isn't known yet, d - length must fit in an i32. If [disp32] could take
					// the address (a sign extended i32), keep a margin, else rip-relative up to the limit
					let d = a - ip as i128;
					let abs_ok = !(0x8000_0000..(1i128 << 64) - 0x8000_0000).contains(&a);
					let rip_ok = if abs_ok { d.abs() < 0x7FFF_FF00 } else { (-0x7FFF_FFFF..=0x8000_0000).contains(&d) };
					if !l.addr32 && rip_ok {
						ins.set_memory_base(Register::RIP);
						ins.set_memory_displ_size(8);
						ins.set_memory_displacement64(a as u64);
					} else {
						// 0x80000000..0xFFFFFFFF doesn't fit in a signed disp32: only with addr32
						let a32 = l.addr32 || (0x8000_0000..=0xFFFF_FFFF).contains(&m.displ);
						ins.set_memory_displ_size(if a32 { 4 } else { 8 });
						ins.set_memory_displacement64(m.displ as u64);
					}
				} else {
					ins.set_memory_displ_size(if m.displ == 0 { 0 } else { 1 });
					ins.set_memory_displacement64(m.displ as u64);
				}
			}
			_ => return Err("memory operand not allowed"),
		}
		Ok(())
	}
}

// ---------------------------------------------------------------- Helpers

/// Operand lists to try for a code: append the pseudo-op immediate, take the opmask as an operand of its own
/// (iced's Intel/XED style), fill in implicit operands that the text leaves out (stosb [rdi] without al,
/// movsb without operands, shl eax without 1, ...)
fn variants(code: Code, pseudo: Option<u8>, l: &Line) -> Vec<Line> {
	let oc = code.op_code();
	let kinds: Vec<K> = (0..oc.op_count()).map(|i| oc.op_kind(i)).collect();
	let mut l = l.clone();
	if let Some(v) = pseudo {
		l.ops.push(Op::Imm(v as i128));
	}
	let is_k = |k: Option<&K>| matches!(k, Some(K::k_reg | K::k_rm | K::k_vvvv | K::k_or_mem | K::kp1_reg));
	if l.ops.len() == kinds.len() + 1 && l.mask == Register::None && oc.can_use_op_mask_register() {
		if let Some(p) = (0..l.ops.len()).find(|&i| matches!(l.ops[i], Op::Reg(r) if r.is_k()) && !is_k(kinds.get(i))) {
			if let Op::Reg(r) = l.ops.remove(p) {
				l.mask = r;
			}
		}
	}
	// Implicit address registers shown by the formatters (clzero eax, vmrun rax, invlpga rax,ecx): width -> addr32
	if kinds.is_empty()
		&& oc.address_size() != 0
		&& !l.ops.is_empty()
		&& l.ops.iter().all(|o| matches!(o, Op::Reg(r) if r.is_gpr32() || r.is_gpr64()))
	{
		if let Op::Reg(r) = l.ops[0] {
			l.addr32 = r.is_gpr32();
		}
		l.ops.clear();
	}
	// Short forms: imul reg,imm = imul reg,reg,imm; fcomp = fcomp st,st(1); fdivrp = fdivrp st(1),st (st(i) is st(1))
	if l.mnemonic == "imul" && kinds.len() == 3 && l.ops.len() == 2 && matches!((&l.ops[0], &l.ops[1]), (Op::Reg(_), Op::Imm(_))) {
		l.ops.insert(1, l.ops[0].clone());
	}
	if l.ops.is_empty()
		&& kinds.len() == 2
		&& matches!(l.mnemonic.as_str(), "fcom" | "fcomp" | "fucom" | "fucomp" | "fxch" | "faddp" | "fmulp" | "fsubp" | "fsubrp" | "fdivp" | "fdivrp")
	{
		for k in &kinds {
			l.ops.push(Op::Reg(match k {
				K::st0 => Register::ST0,
				K::sti_opcode => Register::ST1,
				_ => break,
			}));
		}
	}
	// FPU memory forms show "st" as an extra operand (fadd st,dword ptr [rax])
	if l.ops.len() == kinds.len() + 1 && !kinds.contains(&K::st0) {
		if let Some(p) = l.ops.iter().position(|o| matches!(o, Op::Reg(Register::ST0))) {
			l.ops.remove(p);
		}
	}
	let string = kinds.iter().any(|k| matches!(k, K::seg_rSI | K::es_rDI | K::seg_rDI | K::seg_rBX_al));
	// maskmovq mm1,mm2,fs: the segment of the implicit [rdi] as the last operand
	let mut iseg = Register::None;
	if string && !matches!(kinds.last(), Some(K::seg_reg | K::es | K::cs | K::ss | K::ds | K::fs | K::gs)) {
		if let Some(&Op::Reg(r)) = l.ops.last() {
			if r.is_segment_register() {
				iseg = r;
				l.ops.pop();
			}
		}
	}
	if l.ops.len() >= kinds.len() {
		// xchg is commutative: MASM/Capstone often write the register first
		if l.mnemonic == "xchg" && l.ops.len() == 2 {
			let mut swapped = l.clone();
			swapped.ops.swap(0, 1);
			return vec![l, swapped];
		}
		return vec![l];
	}
	let skippable: Vec<usize> = (0..kinds.len())
		.filter(|&i| match kinds[i] {
			K::seg_rSI | K::es_rDI | K::seg_rDI | K::seg_rBX_al | K::imm8_const_1 => true,
			K::al | K::ax | K::eax | K::rax | K::dx => string,
			K::st0 => kinds.contains(&K::sti_opcode),
			_ => false,
		})
		.collect();
	let missing = kinds.len() - l.ops.len();
	let mut out = Vec::new();
	for mask in 0u32..(1 << skippable.len()) {
		if mask.count_ones() as usize != missing {
			continue;
		}
		let skip: Vec<usize> = (0..skippable.len()).filter(|b| mask & (1 << b) != 0).map(|b| skippable[b]).collect();
		let mut given = l.ops.iter();
		let mut v = l.clone();
		v.ops = (0..kinds.len())
			.map(|i| if skip.contains(&i) { implicit(kinds[i], l.addr32, iseg) } else { given.next().cloned().unwrap_or(Op::Imm(0)) })
			.collect();
		out.push(v);
	}
	if out.is_empty() {
		out.push(l);
	}
	out
}

// OpKind of an immediate operand, None if operand `i` isn't an immediate
fn imm_op_kind(kinds: &[K], i: usize) -> Option<OpKind> {
	Some(match kinds[i] {
		K::imm8 if i > 0 && matches!(kinds[i - 1], K::imm8 | K::imm16) => OpKind::Immediate8_2nd,
		K::imm8 | K::imm8_const_1 | K::imm4_m2z => OpKind::Immediate8,
		K::imm8sex16 => OpKind::Immediate8to16,
		K::imm8sex32 => OpKind::Immediate8to32,
		K::imm8sex64 => OpKind::Immediate8to64,
		K::imm16 => OpKind::Immediate16,
		K::imm32 => OpKind::Immediate32,
		K::imm32sex64 => OpKind::Immediate32to64,
		K::imm64 => OpKind::Immediate64,
		_ => return None,
	})
}

// A plausible instruction of `code` for the formatters (they look at the operands, e.g. st/st(i), and assert them)
fn sample(code: Code) -> Instruction {
	let oc = code.op_code();
	let kinds: Vec<K> = (0..oc.op_count()).map(|i| oc.op_kind(i)).collect();
	let mut ins = Instruction::default();
	ins.set_code(code);
	ins.set_code_size(CodeSize::Code64);
	for (i, &k) in kinds.iter().enumerate() {
		let n = i as u32;
		let reg = match k {
			K::r8_reg | K::r8_opcode | K::r8_or_mem => Register::DL,
			K::r16_reg | K::r16_reg_mem | K::r16_rm | K::r16_opcode | K::r16_or_mem => Register::DX,
			K::r32_reg | K::r32_reg_mem | K::r32_rm | K::r32_opcode | K::r32_vvvv | K::r32_or_mem | K::r32_or_mem_mpx => Register::EDX,
			K::r64_reg | K::r64_reg_mem | K::r64_rm | K::r64_opcode | K::r64_vvvv | K::r64_or_mem | K::r64_or_mem_mpx => Register::RDX,
			K::seg_reg | K::ds => Register::DS,
			K::k_reg | K::k_rm | K::k_vvvv | K::k_or_mem | K::kp1_reg => Register::K2,
			K::mm_reg | K::mm_rm | K::mm_or_mem => Register::MM1,
			K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 | K::xmm_is5 | K::xmm_or_mem | K::xmmp3_vvvv => Register::XMM4,
			K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 | K::ymm_or_mem => Register::YMM4,
			K::zmm_reg | K::zmm_rm | K::zmm_vvvv | K::zmm_or_mem | K::zmmp3_vvvv => Register::ZMM4,
			K::cr_reg => Register::CR0,
			K::dr_reg => Register::DR0,
			K::tr_reg => Register::TR3,
			K::bnd_reg | K::bnd_or_mem_mpx => Register::BND1,
			K::tmm_reg | K::tmm_rm | K::tmm_vvvv => Register::TMM1,
			K::es => Register::ES,
			K::cs => Register::CS,
			K::ss => Register::SS,
			K::fs => Register::FS,
			K::gs => Register::GS,
			K::al => Register::AL,
			K::cl => Register::CL,
			K::ax => Register::AX,
			K::dx => Register::DX,
			K::eax => Register::EAX,
			K::rax => Register::RAX,
			K::st0 => Register::ST0,
			K::sti_opcode => Register::ST2,
			_ => Register::None,
		};
		if reg != Register::None {
			ins.set_op_kind(n, OpKind::Register);
			ins.set_op_register(n, reg);
		} else if let Some(kind) = imm_op_kind(&kinds, i) {
			ins.set_op_kind(n, kind);
			let _ = ins.try_set_immediate_u64(n, (k == K::imm8_const_1) as u64);
		} else {
			let kind = match k {
				K::br16_1 | K::br16_2 => OpKind::NearBranch16,
				K::br32_1 | K::br32_4 => OpKind::NearBranch32,
				K::br64_1 | K::br64_4 | K::xbegin_2 | K::xbegin_4 => OpKind::NearBranch64,
				K::seg_rSI => OpKind::MemorySegRSI,
				K::es_rDI => OpKind::MemoryESRDI,
				K::seg_rDI => OpKind::MemorySegRDI,
				_ => OpKind::Memory,
			};
			ins.set_op_kind(n, kind);
			if kind == OpKind::Memory {
				ins.set_memory_index_scale(1);
				match k {
					K::mem_offs => ins.set_memory_displ_size(8),
					K::seg_rBX_al => {
						ins.set_memory_base(Register::RBX);
						ins.set_memory_index(Register::AL);
					}
					K::mem_vsib32x | K::mem_vsib64x => {
						ins.set_memory_base(Register::RAX);
						ins.set_memory_index(Register::XMM1);
					}
					K::mem_vsib32y | K::mem_vsib64y => {
						ins.set_memory_base(Register::RAX);
						ins.set_memory_index(Register::YMM1);
					}
					K::mem_vsib32z | K::mem_vsib64z => {
						ins.set_memory_base(Register::RAX);
						ins.set_memory_index(Register::ZMM1);
					}
					_ => ins.set_memory_base(Register::RAX),
				}
			}
		}
	}
	ins
}

fn implicit(k: K, a32: bool, seg: Register) -> Op {
	let r = |r64: Register, r32: Register| if a32 { r32 } else { r64 };
	match k {
		K::seg_rSI => Op::Mem(Mem { base: r(Register::RSI, Register::ESI), scale: 1, seg, ..Default::default() }),
		K::seg_rBX_al => Op::Mem(Mem { base: r(Register::RBX, Register::EBX), scale: 1, seg, ..Default::default() }),
		K::es_rDI | K::seg_rDI => Op::Mem(Mem { base: r(Register::RDI, Register::EDI), scale: 1, seg, ..Default::default() }),
		K::al => Op::Reg(Register::AL),
		K::ax => Op::Reg(Register::AX),
		K::eax => Op::Reg(Register::EAX),
		K::rax => Op::Reg(Register::RAX),
		K::dx => Op::Reg(Register::DX),
		K::st0 => Op::Reg(Register::ST0),
		_ => Op::Imm(1),
	}
}

// The first INTEL_FORMATTERS formatters give the primary names (all condition code spellings: je/jz, jb/jc/jnae, ...),
// MASM and NASM only add names Intel doesn't know
const INTEL_FORMATTERS: usize = 3;

fn formatters() -> Vec<Box<dyn Formatter>> {
	let mut v: Vec<Box<dyn Formatter>> = vec![Box::new(IntelFormatter::new()), Box::new(IntelFormatter::new()), Box::new(IntelFormatter::new())];
	for (i, f) in v.iter_mut().enumerate().skip(1) {
		let o = f.options_mut();
		o.set_cc_b(if i == 1 { CC_b::c } else { CC_b::nae });
		o.set_cc_ae(if i == 1 { CC_ae::nb } else { CC_ae::nc });
		o.set_cc_e(CC_e::z);
		o.set_cc_ne(CC_ne::nz);
		o.set_cc_be(CC_be::na);
		o.set_cc_a(CC_a::nbe);
		o.set_cc_p(CC_p::pe);
		o.set_cc_np(CC_np::po);
		o.set_cc_l(CC_l::nge);
		o.set_cc_ge(CC_ge::nl);
		o.set_cc_le(CC_le::ng);
		o.set_cc_g(CC_g::nle);
	}
	v.push(Box::new(MasmFormatter::new()));
	v.push(Box::new(NasmFormatter::new()));
	v
}

// Encodes at `ip`. For [rip+d] the target (iced stores the absolute target) depends on the length: encode twice.
fn encode(ins: &Instruction, rip_rel: Option<i128>, ip: u64) -> Result<Vec<u8>, String> {
	let mut enc = Encoder::new(64);
	let mut ins = *ins;
	if let Some(d) = rip_rel {
		let mask = if ins.memory_base() == Register::EIP { u32::MAX as u64 } else { u64::MAX };
		ins.set_memory_displacement64(ip & mask);
		let len = enc.encode(&ins, ip).map_err(|e| e.to_string())?;
		let _ = enc.take_buffer();
		ins.set_memory_displacement64((ip as i128 + len as i128 + d) as u64 & mask);
	}
	enc.encode(&ins, ip).map_err(|e| e.to_string())?;
	Ok(enc.take_buffer())
}

// The statements of `text` with their 1-based line: `//` comments removed and split at `;` (both outside quotes),
// `times N x`/`nop:N` repeated, anonymous labels `@@:` named `@@1`, `@@2`, ... and `@b`/`@f` replaced by them
fn statements(text: &str) -> (Vec<(usize, String)>, Vec<AsmError>) {
	let mut out: Vec<(usize, String)> = Vec::new();
	let mut errors = Vec::new();
	for (no, phys) in text.split('\n').enumerate() {
		let b = phys.as_bytes();
		let (mut quote, mut start, mut end, mut k) = (None, 0, b.len(), 0);
		let mut parts = Vec::new();
		while k < b.len() {
			match (quote, b[k]) {
				(Some(q), c) if c == q => quote = None,
				(Some(_), _) => {}
				(None, c @ (b'"' | b'\'')) => quote = Some(c),
				(None, b';') => {
					parts.push(&phys[start..k]);
					start = k + 1;
				}
				(None, b'/') if b.get(k + 1) == Some(&b'/') => {
					end = k;
					break;
				}
				_ => {}
			}
			k += 1;
		}
		parts.push(&phys[start..end]);
		for part in parts {
			// A label before `times`/`nop:N` belongs to the first repetition (`nop:2` itself isn't a label)
			let s = part.trim();
			let (label, body) = match s.find(':') {
				Some(p) if is_ident(s[..p].trim()) && !s.get(..4).is_some_and(|x| x.eq_ignore_ascii_case("nop:")) => (&s[..=p], s[p + 1..].trim()),
				_ => ("", s),
			};
			match repeat(body) {
				Ok((n, x)) if !label.is_empty() => {
					out.push((no + 1, if n == 0 { label.to_string() } else { format!("{label} {x}") }));
					out.extend((1..n).map(|_| (no + 1, x.to_string())));
				}
				Ok((n, x)) => out.extend((0..n).map(|_| (no + 1, x.to_string()))),
				Err(message) => errors.push(AsmError { line: no as u32 + 1, message }),
			}
		}
	}
	let anon = |s: &str| s.strip_prefix("@@").is_some_and(|r| r.trim_start().starts_with(':'));
	let defs: Vec<usize> = (0..out.len()).filter(|&i| anon(&out[i].1)).collect();
	for (i, (no, s)) in out.iter_mut().enumerate() {
		if anon(s) {
			let k = defs.iter().position(|&d| d == i).map_or(0, |p| p + 1);
			*s = format!("@@{k}{}", &s[2..]);
		}
		if is_data(s) {
			continue; // data can't use labels, and a string may contain "@b"
		}
		for (w, before) in [("@b", true), ("@f", false)] {
			let target = if before { defs.iter().rposition(|&d| d <= i) } else { defs.iter().position(|&d| d > i) };
			match (replace_word(s, w, &format!("@@{}", target.map_or(0, |t| t + 1))), target) {
				(None, _) => {}
				(Some(r), Some(_)) => *s = r,
				(Some(_), None) => errors.push(AsmError {
					line: *no as u32,
					message: format!("'{w}' without an anonymous label '@@:' {}", if before { "before it" } else { "after it" }),
				}),
			}
		}
	}
	(out, errors)
}

// `times N x` and `nop:N`: (N, x), else (1, s)
fn repeat(s: &str) -> Result<(u64, &str), String> {
	let (count, stmt) = if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("nop:")) {
		(&s[4..], "nop")
	} else if s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("times")) && s.as_bytes().get(5).is_some_and(|c| c.is_ascii_whitespace()) {
		let rest = s[6..].trim_start();
		match rest.find(char::is_whitespace) {
			Some(p) => (&rest[..p], rest[p..].trim()),
			None => return Err("times without a statement".into()),
		}
	} else {
		return Ok((1, s));
	};
	match parse_num(&count.to_ascii_lowercase()) {
		Some(n @ 0..=4096) => Ok((n as u64, stmt)),
		_ => Err(format!("invalid count '{}' (0 to 4096)", count.trim())),
	}
}

// db/dw/dd/dq, also after a label
fn is_data(s: &str) -> bool {
	let s = match s.find(':') {
		Some(p) if is_ident(s[..p].trim()) => &s[p + 1..],
		_ => s,
	};
	let word = s.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
	matches!(word.as_str(), "db" | "dw" | "dd" | "dq")
}

// `s` with the word `w` (any case, not part of a longer identifier) replaced by `by`, None if it has no `w`
fn replace_word(s: &str, w: &str, by: &str) -> Option<String> {
	let lower = s.to_ascii_lowercase();
	let b = lower.as_bytes();
	let ident = |c: u8| c.is_ascii_alphanumeric() || b"_.@$".contains(&c);
	let (mut out, mut last, mut from, mut found) = (String::new(), 0, 0, false);
	while let Some(p) = lower[from..].find(w) {
		let (p, e) = (from + p, from + p + w.len());
		if (p == 0 || !ident(b[p - 1])) && (e == b.len() || !ident(b[e])) {
			out.push_str(&s[last..p]);
			out.push_str(by);
			last = e;
			found = true;
		}
		from = e;
	}
	out.push_str(&s[last..]);
	found.then_some(out)
}

// Values of a data directive: split at ',' outside quotes
fn split_data(s: &str) -> Vec<&str> {
	let mut v = Vec::new();
	let (mut quote, mut start) = (None, 0);
	for (i, c) in s.char_indices() {
		match (quote, c) {
			(Some(q), c) if c == q => quote = None,
			(Some(_), _) => {}
			(None, '"' | '\'') => quote = Some(c),
			(None, ',') => {
				v.push(&s[start..i]);
				start = i + 1;
			}
			_ => {}
		}
	}
	v.push(&s[start..]);
	v
}

fn split_operands(s: &str) -> Vec<&str> {
	if s.trim().is_empty() {
		return Vec::new();
	}
	let mut v = Vec::new();
	let (mut depth, mut start) = (0i32, 0);
	for (i, c) in s.char_indices() {
		match c {
			'[' | '{' | '(' => depth += 1,
			']' | '}' | ')' => depth -= 1,
			',' if depth == 0 => {
				v.push(&s[start..i]);
				start = i + 1;
			}
			_ => {}
		}
	}
	v.push(&s[start..]);
	v
}

// 0x10, 10h, 0b101, decimal, with a sign
fn parse_num(s: &str) -> Option<i128> {
	let s = s.trim().replace('_', "");
	let (neg, s) = match s.strip_prefix('-') {
		Some(r) => (true, r.trim()),
		None => (false, s.strip_prefix('+').unwrap_or(&s)),
	};
	if !s.starts_with(|c: char| c.is_ascii_digit()) {
		return None;
	}
	let v = if let Some(h) = s.strip_prefix("0x") {
		i128::from_str_radix(h, 16).ok()?
	} else if let Some(h) = s.strip_suffix('h') {
		i128::from_str_radix(h, 16).ok()?
	} else if let Some(b) = s.strip_prefix("0b") {
		i128::from_str_radix(b, 2).ok()?
	} else {
		s.parse::<i128>().ok()?
	};
	if v > u64::MAX as i128 {
		return None;
	}
	Some(if neg { -v } else { v })
}

// Does `v` fit as a sign extended `from`-bit value? iced shows the extended value (0xffffffffffffffa5).
fn sign_extended(v: i128, from: u32, to: u32) -> bool {
	let lo = -(1i128 << (from - 1));
	let hi = (1i128 << (from - 1)) - 1;
	if (lo..=hi).contains(&v) {
		return true;
	}
	let full = 1i128 << to; // the unsigned form of a negative value
	v >= 0 && v < full && (lo..0).contains(&(v - full))
}

fn mem_size_keyword(w: &str) -> Option<&'static [usize]> {
	Some(match w {
		"byte" => &[1],
		"word" => &[2],
		"dword" => &[4],
		"fword" => &[6, 10], // iced: also 16:64 pointers and sgdt/lgdt in 64-bit mode
		"qword" | "mmword" => &[8],
		"tbyte" | "tword" => &[10],
		"xmmword" | "oword" => &[16],
		"ymmword" | "yword" => &[32],
		"zmmword" | "zword" => &[64],
		"fpuenv14" => &[14],
		"fpuenv28" => &[28],
		"fpustate94" => &[94],
		"fpustate108" => &[108],
		"mem384" => &[48],
		_ => return None,
	})
}

fn is_ident(s: &str) -> bool {
	let mut c = s.chars();
	matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_' || ch == '.' || ch == '@')
		&& c.all(|ch| ch.is_ascii_alphanumeric() || "_.@$".contains(ch))
}

fn reg_ok(k: K, r: Register) -> bool {
	match k {
		K::r8_reg | K::r8_opcode | K::r8_or_mem => r.is_gpr8(),
		K::r16_reg | K::r16_reg_mem | K::r16_rm | K::r16_opcode | K::r16_or_mem => r.is_gpr16(),
		K::r32_reg | K::r32_reg_mem | K::r32_rm | K::r32_opcode | K::r32_vvvv | K::r32_or_mem | K::r32_or_mem_mpx => r.is_gpr32(),
		K::r64_reg | K::r64_reg_mem | K::r64_rm | K::r64_opcode | K::r64_vvvv | K::r64_or_mem | K::r64_or_mem_mpx => r.is_gpr64(),
		K::seg_reg => r.is_segment_register(),
		K::k_reg | K::k_rm | K::k_vvvv | K::k_or_mem | K::kp1_reg => r.is_k(), // kp1: k(n),k(n+1), the encoder checks it
		K::mm_reg | K::mm_rm | K::mm_or_mem => r.is_mm(),
		K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 | K::xmm_is5 | K::xmm_or_mem | K::xmmp3_vvvv => r.is_xmm(),
		K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 | K::ymm_or_mem => r.is_ymm(),
		K::zmm_reg | K::zmm_rm | K::zmm_vvvv | K::zmm_or_mem | K::zmmp3_vvvv => r.is_zmm(),
		K::cr_reg => r.is_cr(),
		K::dr_reg => r.is_dr(),
		K::tr_reg => r.is_tr(),
		K::bnd_reg | K::bnd_or_mem_mpx => r.is_bnd(),
		K::tmm_reg | K::tmm_rm | K::tmm_vvvv => r.is_tmm(),
		K::es => r == Register::ES,
		K::cs => r == Register::CS,
		K::ss => r == Register::SS,
		K::ds => r == Register::DS,
		K::fs => r == Register::FS,
		K::gs => r == Register::GS,
		K::al => r == Register::AL,
		K::cl => r == Register::CL,
		K::ax => r == Register::AX,
		K::dx => r == Register::DX,
		K::eax => r == Register::EAX,
		K::rax => r == Register::RAX,
		K::st0 => r == Register::ST0,
		K::sti_opcode => r.is_st(),
		_ => false,
	}
}
