/*
    Iced (Dis)Assembler - C sample: assemble x86-64 text (labels, a symbol, db) and get the errors per line

This example produces the following output:
00001248FC840000 488B05F9FF0000        mov rax,[1248FC850000h]
00001248FC840007 4885C0                test rax,rax
00001248FC84000A 7407                  je short 00001248FC840013h
00001248FC84000C C74024E7030000        mov dword ptr [rax+24h],3E7h
00001248FC840013 48B98877665544332211  mov rcx,1122334455667788h
00001248FC84001D C5F45801              vaddps ymm0,ymm1,[rcx]
00001248FC840021 E9DA000000            jmp 00001248FC840100h
00001248FC840026 CC                    int3
00001248FC840027 CC                    int3
Errors:
line 1: mov: wrong number of operands
line 2: ambiguous memory size ([1, 4, 8] bytes possible), add e.g. 'dword ptr'
line 3: unknown instruction 'foo'
line 4: unknown identifier 'nowhere'
*/
#include <stdio.h>
#include "Iced.h"

#define HEXBYTES_COLUMN_BYTE_LENGTH 20
#define EXAMPLE_CODE_RIP 0x00001248FC840000ULL

/* Lines are separated by '\n' or ';', "//" starts a comment, "name:" defines a label.
   The syntax is the one of the Intel formatter, Capstone layout works too. */
static const char code[] =
  "  mov rax, qword ptr [0x1248FC850000]   // absolute address: becomes rip-relative\n"
  "  test rax, rax\n"
  "  jz skip\n"
  "  mov dword ptr [rax + 0x24], 999\n"
  "skip:\n"
  "  movabs rcx, 0x1122334455667788; vaddps ymm0, ymm1, ymmword ptr [rcx]\n"
  "  jmp back                              // symbol defined by the host\n"
  "  db 0xCC, 0xCC\n";

static const char bad_code[] =
  "mov eax, ebx, ecx\n"
  "add [rax], 1\n"
  "foo eax\n"
  "jmp nowhere\n";

int main(void) {
  struct TextAssembler *assembler;
  struct TIntelFormatter *formatter;
  Decoder *decoder;
  Instruction instruction;
  uint8_t bytes[256], message[128];
  const uint8_t *text, *data;
  size_t size, text_len, i, j;
  uint32_t line;

  assembler = TextAssembler_Create(64);
  TextAssembler_DefineSymbol(assembler, "back", 0x00001248FC840100ULL);

  size = TextAssembler_Assemble(assembler, code, EXAMPLE_CODE_RIP);
  if (size == 0 || size > sizeof(bytes) || !TextAssembler_GetBuffer(assembler, bytes, sizeof(bytes))) {
    printf("Assembling failed.\n");
    return 1;
  }

  /* Disassemble the result */
  decoder = Decoder_Create(64, bytes, size, EXAMPLE_CODE_RIP, DecoderOptions_NONE);
  formatter = IntelFormatter_Create(NULL, NULL, NULL);
  data = bytes;
  while (Decoder_CanDecode(decoder)) {
    Decoder_Decode(decoder, &instruction);
    IntelFormatter_Format(formatter, &instruction, &text, &text_len);
    printf("%016llX ", (unsigned long long)(instruction.next_rip - instruction.len));
    for (i = 0; i < instruction.len; i++)
      printf("%02X", data[i]);
    for (i = 2 * instruction.len; i < HEXBYTES_COLUMN_BYTE_LENGTH + 2; i++)
      printf(" ");
    printf("%.*s\n", (int)text_len, (const char *)text);
    data += instruction.len;
  }

  /* All errors of a block, one or more per line */
  if (TextAssembler_Assemble(assembler, bad_code, EXAMPLE_CODE_RIP) == 0) {
    printf("Errors:\n");
    for (j = 0; j < TextAssembler_GetErrorCount(assembler); j++) {
      TextAssembler_GetError(assembler, j, &line, message, sizeof(message));
      printf("line %u: %s\n", line, (const char *)message);
    }
  }

  IcedFreeMemory((uint8_t *)formatter);
  IcedFreeMemory((uint8_t *)decoder);
  IcedFreeMemory((uint8_t *)assembler);
  printf("Press enter to exit.\n");
  getchar();
  return 0;
}
