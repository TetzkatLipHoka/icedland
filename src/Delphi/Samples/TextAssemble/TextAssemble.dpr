program TextAssemble;

{$APPTYPE CONSOLE}

uses
  SysUtils,

  uIced.Types in '..\..\uIced.Types.pas',
  uIced.Imports in '..\..\uIced.Imports.pas',
  uIced in '..\..\uIced.pas';

{
Assembles x86-64 text (labels, a symbol, db) and shows the errors per line. Needs a DLL with feature text_asm.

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
}

const
  HEXBYTES_COLUMN_BYTE_LENGTH = 20;
  EXAMPLE_CODE_RIP            = $00001248FC840000;
  // Lines are separated by line breaks or ';', '//' starts a comment, 'name:' defines a label.
  // The syntax is the one of the Intel formatter, Capstone layout works too.
  CODE = '  mov rax, qword ptr [0x1248FC850000]   // absolute address: becomes rip-relative' + #10 +
         '  test rax, rax' + #10 +
         '  jz skip' + #10 +
         '  mov dword ptr [rax + 0x24], 999' + #10 +
         'skip:' + #10 +
         '  movabs rcx, 0x1122334455667788; vaddps ymm0, ymm1, ymmword ptr [rcx]' + #10 +
         '  jmp back                              // symbol defined by the host' + #10 +
         '  db 0xCC, 0xCC' + #10;
  BAD_CODE = 'mov eax, ebx, ecx' + #10 +
             'add [rax], 1' + #10 +
             'foo eax' + #10 +
             'jmp nowhere' + #10;
var
  Assembler   : TIcedTextAssembler;
  Decoder     : TIcedDecoder;
  Formatter   : TIcedFormatter;
  Instruction : TInstruction;
  Bytes       : TIcedBytes;
  Assembled   : Boolean;
  sOutput     : String;
  start_index : Integer;
  i           : Integer;
begin
  if NOT IsInitDLL then
    begin
    WriteLn( 'Library not loaded.' );
    WriteLn( 'Press enter to exit.' );
    ReadLn;
    Exit;
    end;

  Assembler := TIcedTextAssembler.Create;
  {$IF CompilerVersion < 23}{$RANGECHECKS OFF}{$IFEND} // RangeCheck might cause Internal-Error C1118
  Assembler.DefineSymbol( 'back', $00001248FC840100 );
  Assembled := Assembler.Assemble( CODE, EXAMPLE_CODE_RIP, Bytes );
  {$IF CompilerVersion < 23}{$RANGECHECKS ON}{$IFEND} // RangeCheck might cause Internal-Error C1118
  if NOT Assembled then
    begin
    WriteLn( 'Assembling failed:' );
    for i := 0 to Assembler.Errors.Count-1 do
      WriteLn( Assembler.Errors[ i ] );
    Assembler.Free;
    WriteLn( 'Press enter to exit.' );
    ReadLn;
    Exit;
    end;

  // Disassemble the result
  Decoder := TIcedDecoder.Create( bt64 );
  {$IF CompilerVersion < 23}{$RANGECHECKS OFF}{$IFEND} // RangeCheck might cause Internal-Error C1118
  Decoder.SetData( @Bytes[ 0 ], Length( Bytes ), EXAMPLE_CODE_RIP, doNONE );
  {$IF CompilerVersion < 23}{$RANGECHECKS ON}{$IFEND} // RangeCheck might cause Internal-Error C1118
  Formatter := TIcedFormatter.Create( ftIntel );
  while Decoder.CanDecode do
    begin
    Decoder.Decode( Instruction );

    {$IF CompilerVersion < 23}{$RANGECHECKS OFF}{$IFEND} // RangeCheck might cause Internal-Error C1118
    start_index := instruction.RIP-EXAMPLE_CODE_RIP;
    {$IF CompilerVersion < 23}{$RANGECHECKS ON}{$IFEND} // RangeCheck might cause Internal-Error C1118
    sOutput := '';
    for i := start_index to start_index+Instruction.len-1 do
      sOutput := sOutput + IntToHex( Bytes[ i ], 2 );
    while ( Length( sOutput ) < HEXBYTES_COLUMN_BYTE_LENGTH+2 ) do
      sOutput := sOutput + ' ';

    WriteLn( Format( '%.16x ', [ instruction.RIP ] ) + sOutput + Formatter.FormatToString( Instruction ) );
    end;
  Decoder.Free;
  Formatter.Free;

  // All errors of a block, one or more per line
  {$IF CompilerVersion < 23}{$RANGECHECKS OFF}{$IFEND} // RangeCheck might cause Internal-Error C1118
  Assembled := Assembler.Assemble( BAD_CODE, EXAMPLE_CODE_RIP, Bytes );
  {$IF CompilerVersion < 23}{$RANGECHECKS ON}{$IFEND} // RangeCheck might cause Internal-Error C1118
  if NOT Assembled then
    begin
    WriteLn( 'Errors:' );
    for i := 0 to Assembler.Errors.Count-1 do
      WriteLn( Assembler.Errors[ i ] );
    end;
  Assembler.Free;

  WriteLn( 'Press enter to exit.' );
  ReadLn;

end.
