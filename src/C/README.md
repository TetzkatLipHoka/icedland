iced-x86 for C
[![Latest version](https://img.shields.io/crates/v/iced-x86.svg)](https://crates.io/crates/iced-x86)
[![Documentation](https://docs.rs/iced-x86/badge.svg)](https://docs.rs/iced-x86)
![License](https://img.shields.io/crates/l/iced-x86.svg)

iced-x86 is a blazing fast and correct x86 (16/32/64-bit) instruction decoder, disassembler and assembler written in Rust.
These headers use it through a DLL (`src/rust/iced-x86-c`), the same one the [Delphi units](../Delphi/README.md) use.

- 👍 Supports all Intel and AMD instructions
- 👍 Correct: All instructions are tested and iced has been tested against other disassemblers/assemblers (xed, gas, objdump, masm, dumpbin, nasm, ndisasm) and fuzzed
- 👍 The formatter supports masm, nasm, gas (AT&T), Intel (XED) and there are many options to customize the output
- 👍 Small decoded instructions, only 40 bytes and the decoder doesn't allocate any memory
- 👍 The encoder can be used to re-encode decoded instructions at any address
- 👍 API to get instruction info, eg. read/written registers, memory and rflags bits; CPUID feature flag, control flow info, etc
- 👍 License: MIT

## Requirements

- Windows, x86 or x64
- C99 or C++ (`stdint.h`, `stdbool.h`). Tested with MSVC (`/W4 /WX`, as C and as C++)

## Files

| File | What | Written by |
|---|---|---|
| `Iced.h` | Functions and structs of the DLL | cbindgen, when `iced-x86-c` is built (`build.rs`) |
| `IcedEnums.h` | Enums and flags (`Code`, `Register`, `Mnemonic`, `OpKind`, ...) | iced's generator (`src/csharp/Intel/Generator`, `-l c`) |
| `Iced.def` | Exports, to create the import library | cbindgen, like `Iced.h` |

Don't edit them, they're overwritten.

## Build

The DLL (needs `rustup target add i686-pc-windows-msvc` for x86):

```bat
cd src\rust\iced-x86-c
cargo build --release
cargo build --release --target i686-pc-windows-msvc
```

`_Build.bat` in that folder does the same and copies the DLLs as they're distributed: `target\dist\Iced.dll` (x86) and `target\dist\Iced64.dll` (x64).

The import library for your program:

```bat
lib /def:Iced.def /name:Iced.dll /machine:x86 /out:Iced.lib
lib /def:Iced.def /name:Iced64.dll /machine:x64 /out:Iced64.lib
```

## Usage

```c
#include "Iced.h"
```

- Objects (`Decoder`, the formatters, `Encoder`, ...) are created with `*_Create()` and freed with `IcedFreeMemory()`
- Functions that return `bool` return `false` if an argument is invalid (eg. a `Code` or `Register` value out of range, a NULL pointer) or iced reports an error. Nothing is written then
- Enum values are passed as integers, eg. `uint16_t Code`, `uint8_t Register`. Use the constants from `IcedEnums.h`, eg. `Code_Mov_r64_rm64`, `Register_RAX`
- `Instruction` is iced's 40-byte struct, it can be copied
- Strings passed to the DLL are UTF-8. Text that isn't valid UTF-8 is read as Latin-1 (ANSI)
- Text returned by the DLL is zero terminated. `*_Format()` returns a pointer into the formatter, valid until the next call. `*_AsString()` copies into your buffer, truncated if needed
- Callbacks get back the `void *UserData` that you passed when creating the object

### Example: decode and format

```c
Instruction instruction;
Decoder *decoder = Decoder_Create(64, code, sizeof(code), 0x00007FFAC46ACDA4ULL, DecoderOptions_NONE);
struct TNasmFormatter *formatter = NasmFormatter_Create(NULL, NULL, NULL);
Formatter_SetFirstOperandCharIndex((uint8_t *)formatter, TFormatterType_Nasm, 10);

while (Decoder_CanDecode(decoder)) {
  const uint8_t *text;
  size_t text_len;
  Decoder_Decode(decoder, &instruction);
  NasmFormatter_Format(formatter, &instruction, &text, &text_len);
  printf("%016llX %s\n", (unsigned long long)(instruction.next_rip - instruction.len), (const char *)text);
}

IcedFreeMemory((uint8_t *)formatter);
IcedFreeMemory((uint8_t *)decoder);
```

### Assemble text (feature `text_asm`)

The DLL assembles x86-64 text, like keystone. It reads the syntax of iced's Intel formatter and is tolerant of the usual
layout differences (Capstone/MASM: spaces, optional `ptr`, `0x10` or `10h`, `movabs`, `st(0)`, `{rn-sae}` as an operand, ...).
A block can have several statements (line breaks or `;`), `//` comments, labels (`name:`, anonymous `@@:` with `@b`/`@f`),
data (`db`/`dw`/`dd`/`dq`: numbers, symbols, floats in `dd`/`dq`, strings: `db "text", 0` the bytes, `dw "text"` UTF-16) and
repeats (`times 3 nop`, `nop:3`). Line numbers count line
breaks, statements separated by `;` share their line. Branches and `[label]` may use labels
and symbols that the host defines, eg. the address to jump back to. Errors come per line. Only 64-bit code is supported.
The feature is on by default, the code is in the crate `src/rust/iced-x86-textasm`.

| Function | What |
|---|---|
| `TextAssembler_Create(Bitness)` | creates the assembler (NULL unless `Bitness` is 64), free it with `IcedFreeMemory()` |
| `TextAssembler_DefineSymbol(Asm, Name, Value)` | defines a symbol (an absolute address) that `TextAssembler_Assemble()` resolves like a label |
| `TextAssembler_Assemble(Asm, Text, RIP)` | assembles `Text` at `RIP`, returns the number of bytes, 0 if it failed |
| `TextAssembler_GetBuffer(Asm, Buffer, Size)` | copies the bytes of the last `TextAssembler_Assemble()`, at most `Size` |
| `TextAssembler_GetLineCount(Asm)` | number of lines with code of the last `TextAssembler_Assemble()` |
| `TextAssembler_GetLine(Asm, Index, &Line, &Address, &Size)` | line `Index`: its 1-based line number, the address of its first byte and its size (the bytes are at `Address - RIP` in the buffer) |
| `TextAssembler_GetErrorCount(Asm)` | number of errors of the last `TextAssembler_Assemble()` |
| `TextAssembler_GetError(Asm, Index, &Line, Message, Size)` | error `Index` (sorted by line): its 1-based line and the message (zero terminated, truncated) |

```c
struct TextAssembler *assembler = TextAssembler_Create(64);
uint8_t bytes[64], message[128];
uint32_t line;
size_t i, size;

TextAssembler_DefineSymbol(assembler, "back", 0x00001248FC840100ULL);
size = TextAssembler_Assemble(assembler, "mov dword ptr [rax + 0x24], 999; jmp back", 0x00001248FC840000ULL);
if (size != 0 && size <= sizeof(bytes))
  TextAssembler_GetBuffer(assembler, bytes, sizeof(bytes)); /* C7 40 24 E7 03 00 00 E9 F4 00 00 00 */
else
  for (i = 0; i < TextAssembler_GetErrorCount(assembler); i++)
    if (TextAssembler_GetError(assembler, i, &line, message, sizeof(message)))
      printf("line %u: %s\n", line, (const char *)message);
IcedFreeMemory((uint8_t *)assembler);
```

See the sample [TextAssemble](Samples/TextAssemble/TextAssemble.c).

## Samples

C versions of the Delphi samples. Each one shows the output it produces in a comment at the top.

| Sample | Shows how to |
|---|---|
| [Disassemble](Samples/Disassemble/Disassemble.c) | decode and format instructions |
| [DisassembleFast](Samples/DisassembleFast/DisassembleFast.c) | disassemble fast with the specialized formatter and a callback |
| [DisassembleOldInstructions](Samples/DisassembleOldInstructions/DisassembleOldInstructions.c) | decode old/removed instructions (MPX, Cyrix, ...), they need decoder options |
| [FormatterOutput](Samples/FormatterOutput/FormatterOutput.c) | format through a callback that gets each piece of text with its kind, eg. to colorize it |
| [SymbolResolver](Samples/SymbolResolver/SymbolResolver.c) | show symbols instead of addresses |
| [GetInstructionInfo](Samples/GetInstructionInfo/GetInstructionInfo.c) | get instruction info, eg. read/written registers and memory, flow control, RFLAGS |
| [VirtualAddress](Samples/VirtualAddress/VirtualAddress.c) | get the virtual address of a memory operand |
| [HookCode](Samples/HookCode/HookCode.c) | move code in memory, eg. to hook a function |
| [CreateAndEncode](Samples/CreateAndEncode/CreateAndEncode.c) | create instructions, encode them with the `BlockEncoder` and disassemble the result |
| [TextAssemble](Samples/TextAssemble/TextAssemble.c) | assemble x86-64 text with labels, a symbol and `db` (feature `text_asm`) and get the errors per line |

`_Build.bat` builds them with MSVC (Visual Studio is found with `vswhere`) for x86 and x64 into `Samples\Bin`, using the DLLs from `src\rust\iced-x86-c\target`.
CI (`build/build-c`) runs them and compares their output with the comment.
