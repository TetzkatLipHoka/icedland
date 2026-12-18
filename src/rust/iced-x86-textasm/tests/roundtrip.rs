// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

// Round trip over iced's 64-bit decoder tests: bytes -> Instruction -> text (formatter) -> TextAssembler -> bytes.
// A line passes if the bytes equal Encoder(original instruction), or if they're another encoding that formats
// to the same text (e.g. `00 F1` instead of `02 CE` for `add cl,dh`).

use iced_x86::{Code, Decoder, DecoderOptions, Encoder, Formatter, IntelFormatter, MemorySizeOptions};
use iced_x86_textasm::TextAssembler;
use std::collections::HashSet;

const IP: u64 = 0x0000_7FFF_1234_0000;

fn decoder_option(name: &str) -> Option<u32> {
	Some(match name {
		"AMD" => DecoderOptions::AMD,
		"Cmpxchg486A" => DecoderOptions::CMPXCHG486A,
		"Cyrix" => DecoderOptions::CYRIX,
		"ForceReservedNop" => DecoderOptions::FORCE_RESERVED_NOP,
		"Jmpe" => DecoderOptions::JMPE,
		"Loadall286" => DecoderOptions::LOADALL286,
		"Loadall386" => DecoderOptions::LOADALL386,
		"MPX" => DecoderOptions::MPX,
		"MovTr" => DecoderOptions::MOV_TR,
		"NoInvalidCheck" => DecoderOptions::NO_INVALID_CHECK,
		"NoLahfSahf64" => DecoderOptions::NO_LAHF_SAHF_64,
		"NoMPFX_0FBC" => DecoderOptions::NO_MPFX_0FBC,
		"NoMPFX_0FBD" => DecoderOptions::NO_MPFX_0FBD,
		"NoPause" => DecoderOptions::NO_PAUSE,
		"NoWbnoinvd" => DecoderOptions::NO_WBNOINVD,
		"OldFpu" => DecoderOptions::OLD_FPU,
		"Pcommit" => DecoderOptions::PCOMMIT,
		"Udbg" => DecoderOptions::UDBG,
		"Umov" => DecoderOptions::UMOV,
		"Xbts" => DecoderOptions::XBTS,
		_ => return None, // KNC (MVEX) isn't a target
	})
}

// (bytes, decoder options) of all valid lines
fn cases() -> Vec<(Vec<u8>, u32)> {
	let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../UnitTests/Intel/Decoder/");
	let mut seen = HashSet::new();
	let mut v = Vec::new();
	for f in ["DecoderTest64.txt", "DecoderTestMisc64.txt", "MemoryTest64.txt"] {
		let text = std::fs::read_to_string(format!("{dir}{f}")).unwrap();
		'line: for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
			let parts: Vec<&str> = line.split(',').collect();
			if parts.len() < 2 || parts[1].trim() == "INVALID" || line.contains("err=") {
				continue;
			}
			let hex: String = parts[0].chars().filter(|c| !c.is_whitespace()).collect();
			let Ok(bytes) = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect::<Result<Vec<u8>, _>>() else {
				continue;
			};
			let mut options = 0;
			for tok in line.split_whitespace() {
				if let Some(o) = tok.strip_prefix("decopt=") {
					match decoder_option(o) {
						Some(x) => options |= x,
						None => continue 'line,
					}
				}
			}
			if seen.insert((bytes.clone(), options)) {
				v.push((bytes, options));
			}
		}
	}
	v
}

// Returns (lines, byte-identical, failures)
fn round_trip(a: &TextAssembler, cases: &[(Vec<u8>, u32)], fmt: &mut dyn Formatter) -> (usize, usize, Vec<(Code, String)>) {
	let (mut total, mut exact, mut failures) = (0, 0, Vec::new());
	let mut enc = Encoder::new(64);
	for (bytes, options) in cases {
		let orig = Decoder::with_ip(64, bytes, IP, *options).decode();
		if orig.is_invalid() || orig.len() != bytes.len() {
			continue;
		}
		enc.encode(&orig, IP).unwrap();
		let expected = enc.take_buffer();
		let mut text = String::new();
		fmt.format(&orig, &mut text);
		total += 1;
		match a.assemble_line(&text, IP) {
			Ok((got, _)) if got == expected => exact += 1,
			Ok((got, _)) => {
				let mut text2 = String::new();
				fmt.format(&Decoder::with_ip(64, &got, IP, *options).decode(), &mut text2);
				if text2 != text {
					failures.push((orig.code(), format!("{text} -> {text2}")));
				}
			}
			Err(e) => failures.push((orig.code(), format!("{text}: {}", e.message))),
		}
	}
	(total, exact, failures)
}

fn check(name: &str, fmt: &mut dyn Formatter) {
	let a = TextAssembler::new(64).unwrap();
	let cases = cases();
	let (total, exact, failures) = round_trip(&a, &cases, fmt);
	let ok = total - failures.len();
	println!(
		"{name}: {total} lines, {ok} ok ({:.2} %), {exact} byte-identical ({:.2} %)",
		100.0 * ok as f64 / total as f64,
		100.0 * exact as f64 / total as f64
	);
	// Known: 19 reserved-NOP encodings format to the same text, skinit shows a register OpCodeInfo doesn't know
	let known = |c: Code| c == Code::Skinit || format!("{c:?}").starts_with("Reservednop_");
	let unexpected: Vec<_> = failures.iter().filter(|(c, _)| !known(*c)).collect();
	assert!(total > 48_000, "test data not found or changed: {total} lines");
	assert!(unexpected.is_empty(), "{} unexpected failures, first ones: {:#?}", unexpected.len(), &unexpected[..unexpected.len().min(20)]);
}

#[test]
fn round_trip_intel() {
	check("Intel", &mut IntelFormatter::new());
}

#[test]
fn round_trip_capstone_layout() {
	let mut f = IntelFormatter::new();
	let o = f.options_mut();
	o.set_memory_size_options(MemorySizeOptions::Always);
	o.set_rip_relative_addresses(true);
	o.set_space_after_operand_separator(true);
	o.set_space_between_memory_add_operators(true);
	check("Capstone layout", &mut f);
}
