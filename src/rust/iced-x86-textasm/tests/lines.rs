// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

use iced_x86_textasm::TextAssembler;

const IP: u64 = 0x1000;

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" ")
}

fn asm() -> TextAssembler {
	TextAssembler::new(64).unwrap()
}

#[test]
fn only_64_bit() {
	assert!(TextAssembler::new(32).is_err());
	assert!(TextAssembler::new(16).is_err());
}

#[test]
fn single_lines() {
	let a = asm();
	let cases: &[(&str, &str)] = &[
		// iced's Intel syntax
		("mov rax, qword ptr [rip + 0x10]", "48 8B 05 10 00 00 00"),
		("movabs rax, 0x1122334455667788", "48 B8 88 77 66 55 44 33 22 11"),
		("MOV EAX, DWORD PTR [RBP-8]", "8B 45 F8"),
		("add rsp, -8", "48 83 C4 F8"),
		("add rsp, 0xfffffffffffffff8", "48 83 C4 F8"),
		("mov dword ptr fs:[rax + rbx*4 + 0x10], 1", "64 C7 44 98 10 01 00 00 00"),
		("vaddps zmm1 {k1} {z}, zmm2, dword ptr [rax]{1to16}", "62 F1 6C D9 58 08"),
		("vaddps zmm1{k1}{z}, zmm2, zmm3, {rn-sae}", "62 F1 6C 99 58 CB"),
		("fld st(1)", "D9 C1"),
		("jz 0x1010", "74 0E"),
		("jmp 0x2000", "E9 FB 0F 00 00"),
		("rep movsb", "F3 A4"),
		("lock cmpxchg qword ptr [rdi], rcx", "F0 48 0F B1 0F"),
		("cmpeqps xmm1, xmm2", "0F C2 CA 00"),
		("mov eax, 0ah", "B8 0A 00 00 00"),
		("lea rax, [0x1100]", "48 8D 05 F9 00 00 00"),
		("movsd xmm0, qword ptr [rsi]", "F2 0F 10 06"),
		("movsd", "A5"),
		// Capstone and keystone habits
		("movabs eax, dword ptr [0x1122334455667788]", "A1 88 77 66 55 44 33 22 11"),
		("mov eax, -1", "B8 FF FF FF FF"),
		("call qword ptr [rip + 0x1234]", "FF 15 34 12 00 00"),
		("nop dword ptr [rax + rax]", "0F 1F 04 00"),
		("rep stosq qword ptr [rdi], rax", "F3 48 AB"),
		("sete al", "0F 94 C0"),
		("cmovne rax, rbx", "48 0F 45 C3"),
		("finit", "9B DB E3"),
		("shl eax", "D1 E0"),
		("xchg rax, qword ptr [rbx]", "48 87 03"),
		("fadd st(0), st(3)", "D8 C3"),
		("vpxor xmm0, xmm0, xmm0", "C5 F9 EF C0"),
		("Mov Rax , Qword Ptr [ Rsp + 0x28 ]", "48 8B 44 24 28"),
		("int3", "CC"),
		("syscall", "0F 05"),
	];
	let mut bad = Vec::new();
	for (src, want) in cases {
		match a.assemble_line(src, IP) {
			Ok((b, _)) if hex(&b) == *want => {}
			r => bad.push(format!("{src}: want {want}, got {:?}", r.map(|(b, _)| hex(&b)))),
		}
	}
	assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn block_with_labels() {
	let a = asm();
	let b = a.assemble("start: xor eax, eax\n inc eax ; cmp eax, 10\n jne start\n ret", IP).unwrap();
	assert_eq!(hex(&b), "31 C0 FF C0 83 F8 0A 75 F7 C3");
	let b = a.assemble("mov rax, [data] // comment\n jmp over\n data: db 1, 2, 0x90\n over: ret", IP).unwrap();
	assert_eq!(hex(&b), "48 8B 05 02 00 00 00 EB 03 01 02 90 C3");
}

#[test]
fn block_with_symbols() {
	let mut a = asm();
	assert!(a.define_symbol("back", 0x2000));
	assert!(!a.define_symbol("rax", 1));
	assert!(!a.define_symbol("1abc", 1));
	// jmp back to the game code: rel32 from 0x1005
	let b = a.assemble("mov eax, 1\njmp back", IP).unwrap();
	assert_eq!(hex(&b), "B8 01 00 00 00 E9 F6 0F 00 00");
	let e = a.assemble("back: nop", IP).unwrap_err();
	assert_eq!(e[0].line, 1);
}

#[test]
fn lines_with_addresses() {
	let a = asm();
	// line 2 is only a label, line 3 has two statements, line 4 is empty
	let (b, l) = a.assemble_lines("mov eax, 1\nskip:\njz skip; nop // c\n\ndb 1, 2", IP).unwrap();
	assert_eq!(hex(&b), "B8 01 00 00 00 74 FE 90 01 02");
	let got: Vec<(u32, u64, u32)> = l.iter().map(|l| (l.line, l.address, l.size)).collect();
	assert_eq!(got, [(1, IP, 5), (3, IP + 5, 3), (5, IP + 8, 2)]);
	// Errors count line breaks too, not ';'
	let e = a.assemble_lines("nop; blah eax\nnop", IP).unwrap_err();
	assert_eq!(e[0].line, 1);
}

#[test]
fn errors_per_line() {
	let a = asm();
	let e = a.assemble("mov eax, foo\nblah eax\nmov eax, [rax+]\nnop", IP).unwrap_err();
	let lines: Vec<u32> = e.iter().map(|e| e.line).collect();
	assert_eq!(lines, [1, 2, 3]);
	assert_eq!(e[0].message, "unknown identifier 'foo'");
	assert_eq!(e[1].message, "unknown instruction 'blah'");
	let msg = |s: &str| a.assemble_line(s, IP).unwrap_err().message;
	assert_eq!(msg("add rax, 0x1ffffffff"), "add: operand 2: immediate out of range");
	assert_eq!(msg("mov al, bx"), "mov: operand 2: invalid register");
	assert_eq!(msg("mov eax, ebx, ecx"), "mov: wrong number of operands");
	assert!(msg("add [rax], 1").starts_with("ambiguous memory size ([1, 4, 8] bytes possible)"));
	assert_eq!(msg("jmp [rax"), "missing ']'");
	assert_eq!(msg("mov rax, [rbx+rcx*3]"), "invalid scale '3', must be 1, 2, 4 or 8");
}
