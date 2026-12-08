#!/usr/bin/env python3
"""SSE carriage-return injection tests.

Compiles the framework's own framing procedures and its SSE parser, then
feeds caller-supplied event, id, data, and comment text through them.

The cases below are the specification for the fix. They fail while a
carriage return or line feed in those fields can end the current event and
introduce another event name, id, or data field. They pass when:

* data is split on both CR and LF and each piece is written as its own
  data field, and
* the event name, id, and comment either contain no CR/LF when written, or
  the write is refused before any byte is sent.

Run (Free Pascal 3.2 is required):

    python3 unittests/general/TestClient/test_sse_cr_injection.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
CONTROLLER = ROOT / "sources" / "MVCFramework.SSEController.pas"
WRITER = ROOT / "sources" / "MVCFramework.SSE.Writer.pas"
PARSER = ROOT / "sources" / "MVCFramework.SSEClient.pas"
CHAT = ROOT / "samples" / "sse_chat" / "ChatSSEControllerU.pas"

EVIL_EVENT = "EVILNAME"
EVIL_ID = "EVILID"
EVIL_DATA = "EVILDATA"


def extract_routine(text: str, signature: str) -> str:
    """Return the routine whose declaration starts with signature, through its final end."""
    start = text.find(signature)
    if start < 0:
        raise AssertionError("signature not found: " + signature)
    # Do not match a shorter overload that is only a prefix of a longer one.
    after = start + len(signature)
    if after < len(text) and (text[after].isalnum() or text[after] == "_"):
        raise AssertionError("signature matched a prefix: " + signature)
    return text[start : _end_of_routine(text, start)]


def _end_of_routine(text: str, start: int) -> int:
    i = start
    n = len(text)
    depth = 0
    seen_begin = False
    while i < n:
        if text.startswith("'", i):
            i += 1
            while i < n:
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if text.startswith("//", i):
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if text.startswith("{", i):
            end = text.find("}", i)
            i = n if end < 0 else end + 1
            continue
        if text.startswith("(*", i):
            end = text.find("*)", i)
            i = n if end < 0 else end + 2
            continue
        word = _word_at(text, i)
        # begin/end, case/end, and try/end all share the same nesting.
        if word in ("begin", "case", "try"):
            depth += 1
            seen_begin = True
            i += len(word)
            continue
        if word == "end" and seen_begin:
            depth -= 1
            i += 3
            if depth == 0:
                while i < n and text[i] in " \t\r\n":
                    i += 1
                if i < n and text[i] == ";":
                    i += 1
                return i
            continue
        i += 1
    raise AssertionError("unterminated routine at offset %d" % start)


def _word_at(text: str, i: int) -> str:
    if i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
        return ""
    j = i
    while j < len(text) and (text[j].isalnum() or text[j] == "_"):
        j += 1
    return text[i:j].lower()


def _must_replace(body: str, old: str, new: str, label: str) -> str:
    if old not in body:
        raise AssertionError("expected statement missing from %s: %s" % (label, old))
    return body.replace(old, new)


def build_harness() -> str:
    controller = CONTROLLER.read_text(encoding="utf-8")
    writer = WRITER.read_text(encoding="utf-8")
    parser = PARSER.read_text(encoding="utf-8")
    chat = CHAT.read_text(encoding="utf-8")

    flush = extract_routine(controller, "procedure FlushQueue;")
    flush = _must_replace(flush, "LIOHandler.WriteBufferOpen", "IOBufferOpen", "FlushQueue")
    flush = _must_replace(flush, "LIOHandler.WriteBufferClose", "IOBufferClose", "FlushQueue")
    flush = _must_replace(flush, "LIOHandler.Write(", "IOWrite(", "FlushQueue")
    flush = _must_replace(flush, "TThread.GetTickCount", "0", "FlushQueue")

    raw = extract_routine(writer, "procedure TMVCStreamWriter.WriteRaw(const AText: string);")
    raw = raw.replace("TMVCStreamWriter", "THarnessWriter")
    raw = _must_replace(
        raw,
        "TIdIOHandler(FIOHandler).Write(AText, IIdTextEncoding(FEncodingIntf));",
        "GOutput := GOutput + AText;",
        "WriteRaw",
    )
    begin_buf = extract_routine(writer, "procedure TMVCStreamWriter.BeginBuffer;")
    begin_buf = begin_buf.replace("TMVCStreamWriter", "THarnessWriter")
    begin_buf = _must_replace(
        begin_buf,
        "TIdIOHandler(FIOHandler).WriteBufferOpen;",
        ";",
        "BeginBuffer",
    )
    end_buf = extract_routine(writer, "procedure TMVCStreamWriter.EndBuffer;")
    end_buf = end_buf.replace("TMVCStreamWriter", "THarnessWriter")
    end_buf = _must_replace(
        end_buf,
        "TIdIOHandler(FIOHandler).WriteBufferClose;",
        ";",
        "EndBuffer",
    )
    connected = extract_routine(writer, "function TMVCStreamWriter.Connected: Boolean;")
    connected = connected.replace("TMVCStreamWriter", "THarnessWriter")

    send = extract_routine(
        writer, "procedure TMVCSSEWriter.Send(const AEvent, AData: string; const AId: string);"
    )
    send = send.replace("TMVCSSEWriter", "THarnessWriter")
    send_data = extract_routine(writer, "procedure TMVCSSEWriter.Send(const AData: string);")
    send_data = send_data.replace("TMVCSSEWriter", "THarnessWriter")
    send_comment = extract_routine(
        writer, "procedure TMVCSSEWriter.SendComment(const AText: string);"
    )
    send_comment = send_comment.replace("TMVCSSEWriter", "THarnessWriter")

    parse_field = extract_routine(
        parser, "procedure ParseSSEField(const ALine: string; out AFieldName, AFieldValue: string);"
    )
    ctor = extract_routine(parser, "constructor TSSEClientParser.Create;")
    dtor = extract_routine(parser, "destructor TSSEClientParser.Destroy;")
    reset_state = extract_routine(parser, "procedure TSSEClientParser.ResetEventState;")
    reset = extract_routine(parser, "procedure TSSEClientParser.Reset;")
    dispatch = extract_routine(parser, "procedure TSSEClientParser.DispatchEvent;")
    process = extract_routine(parser, "procedure TSSEClientParser.ProcessBuffer;")
    feed = extract_routine(parser, "procedure TSSEClientParser.Feed(const AData: string);")

    if "const\n  DEFAULT_RECONNECT_TIMEOUT = 10000;" not in parser and \
            "DEFAULT_RECONNECT_TIMEOUT = 10000;" not in parser:
        raise AssertionError("parser timeout constant changed")
    if "LF = #10;" not in parser or "CR = #13;" not in parser:
        raise AssertionError("parser CR/LF constants changed")

    join_expr = _chat_data_expr(chat, "has joined the chat")
    leave_expr = _chat_data_expr(chat, "has left the chat")

    script = HARNESS
    for key, value in (
        ("FLUSH", flush),
        ("RAW", raw),
        ("BEGIN_BUF", begin_buf),
        ("END_BUF", end_buf),
        ("CONNECTED", connected),
        ("SEND", send),
        ("SEND_DATA", send_data),
        ("SEND_COMMENT", send_comment),
        ("PARSE_FIELD", parse_field),
        ("CTOR", ctor),
        ("DTOR", dtor),
        ("RESET_STATE", reset_state),
        ("RESET", reset),
        ("DISPATCH", dispatch),
        ("PROCESS", process),
        ("FEED", feed),
        ("JOIN_EXPR", join_expr),
        ("LEAVE_EXPR", leave_expr),
    ):
        token = "@@%s@@" % key
        if token not in script:
            raise AssertionError("harness is missing " + token)
        script = script.replace(token, value)
    return script


def _chat_data_expr(chat: str, suffix: str) -> str:
    needle = "'" + '"' + "' + LUsername + '" + suffix + "\"'"
    # Actual source: '"' + LUsername + ' has joined the chat"'
    actual = "'\"' + LUsername + ' " + suffix + "\"'"
    if actual not in chat:
        raise AssertionError("chat data expression not found for " + suffix)
    return actual


HARNESS = r"""
program sse_cr_harness;
{$mode delphi}
uses SysUtils, Classes;

const
  LF = #10;
  CR = #13;
  DEFAULT_RECONNECT_TIMEOUT = 10000;

type
  TSSEMessage = record
    Event: string;
    Data: string;
    Id: string;
  end;
  TSSEQueueItemKind = (ssMessage, ssComment, ssDisconnect);
  TSSEQueueItem = record
    Kind: TSSEQueueItemKind;
    Message: TSSEMessage;
    Comment: string;
  end;
  TStubConn = class
    LastEventId: string;
    function DequeueAll: TArray<TSSEQueueItem>;
    procedure MarkDisconnected;
  end;
  THarnessWriter = class
  public
    FConnected: Boolean;
    function Connected: Boolean;
    procedure WriteRaw(const AText: string);
    procedure BeginBuffer;
    procedure EndBuffer;
    procedure Send(const AEvent, AData: string; const AId: string = ''); overload;
    procedure Send(const AData: string); overload;
    procedure SendComment(const AText: string);
  end;
  TSSEClientEvent = procedure(const AId, AEvent, AData: string);
  TSSEClientParser = class
  private
    fBuffer: string;
    fCurrentId: string;
    fCurrentEvent: string;
    fCurrentData: TStringList;
    fLastEventId: string;
    fReconnectTimeout: Integer;
    fOnEvent: TSSEClientEvent;
    procedure ProcessBuffer;
    procedure DispatchEvent;
    procedure ResetEventState;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Feed(const AData: string);
    procedure Reset;
    property OnEvent: TSSEClientEvent read fOnEvent write fOnEvent;
  end;

var
  GOutput: string;
  GRaised: string;
  GQueue: TArray<TSSEQueueItem>;
  LConnection: TStubConn;
  LEncoding: TObject;
  LLastHeartbeat: Cardinal;
  GEvents: array of record
    Id, Event, Data: string;
  end;

function TStubConn.DequeueAll: TArray<TSSEQueueItem>;
begin
  Result := GQueue;
  SetLength(GQueue, 0);
end;

procedure TStubConn.MarkDisconnected;
begin
end;

procedure IOWrite(const AText: string; AEncoding: TObject);
begin
  GOutput := GOutput + AText;
end;

procedure IOBufferOpen;
begin
end;

procedure IOBufferClose;
begin
end;

@@FLUSH@@

@@RAW@@

@@BEGIN_BUF@@

@@END_BUF@@

@@CONNECTED@@

@@SEND@@

@@SEND_DATA@@

@@SEND_COMMENT@@

@@PARSE_FIELD@@

@@CTOR@@

@@DTOR@@

@@RESET_STATE@@

@@RESET@@

@@DISPATCH@@

@@PROCESS@@

@@FEED@@

procedure CaptureEvent(const AId, AEvent, AData: string);
begin
  SetLength(GEvents, Length(GEvents) + 1);
  GEvents[High(GEvents)].Id := AId;
  GEvents[High(GEvents)].Event := AEvent;
  GEvents[High(GEvents)].Data := AData;
end;

function HexOf(const S: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(S) do
    Result := Result + IntToHex(Ord(S[I]), 4);
end;

function FromHex(const H: string): string;
var
  I: Integer;
begin
  Result := '';
  I := 1;
  while I + 3 <= Length(H) do
  begin
    Result := Result + Chr(StrToInt('$' + Copy(H, I, 4)));
    Inc(I, 4);
  end;
end;

procedure Report(const AName: string);
var
  I: Integer;
  LParser: TSSEClientParser;
begin
  SetLength(GEvents, 0);
  LParser := TSSEClientParser.Create;
  try
    LParser.OnEvent := CaptureEvent;
    LParser.Feed(GOutput);
  finally
    LParser.Free;
  end;
  Writeln('CASE ', AName);
  Writeln('RAISED ', HexOf(GRaised));
  Writeln('OUTPUT ', HexOf(GOutput));
  for I := 0 to High(GEvents) do
    Writeln('EVENT ', HexOf(GEvents[I].Id), ' ', HexOf(GEvents[I].Event), ' ',
      HexOf(GEvents[I].Data));
  Writeln('ENDCASE');
end;

procedure RunController(const AName: string; AKind: TSSEQueueItemKind;
  const AEvent, AData, AId, AComment: string);
var
  LItem: TSSEQueueItem;
begin
  GOutput := '';
  GRaised := '';
  LItem.Kind := AKind;
  LItem.Message.Event := AEvent;
  LItem.Message.Data := AData;
  LItem.Message.Id := AId;
  LItem.Comment := AComment;
  SetLength(GQueue, 1);
  GQueue[0] := LItem;
  try
    FlushQueue;
  except
    on E: Exception do
      GRaised := E.Message;
  end;
  Report(AName);
end;

procedure RunWriter(const AName, AOp, AEvent, AData, AId, AComment: string);
var
  LWriter: THarnessWriter;
begin
  GOutput := '';
  GRaised := '';
  LWriter := THarnessWriter.Create;
  try
    LWriter.FConnected := True;
    try
      if AOp = 'send' then
        LWriter.Send(AEvent, AData, AId)
      else if AOp = 'data' then
        LWriter.Send(AData)
      else if AOp = 'comment' then
        LWriter.SendComment(AComment)
      else
        raise Exception.Create('unknown op');
    except
      on E: Exception do
        GRaised := E.Message;
    end;
  finally
    LWriter.Free;
  end;
  Report(AName);
end;

procedure RunChat(const AName, LUsername, AWhich: string);
var
  LEvent, LData: string;
begin
  LEvent := 'system';
  if AWhich = 'join' then
    LData := @@JOIN_EXPR@@
  else
    LData := @@LEAVE_EXPR@@;
  RunController(AName, ssMessage, LEvent, LData, '', '');
end;

var
  LCmd, LName, LOp, LKind, LEvent, LData, LId, LComment, LWhich: string;
begin
  LConnection := TStubConn.Create;
  LEncoding := nil;
  try
    while not Eof do
    begin
      ReadLn(LCmd);
      if LCmd = '' then
        Continue;
      if LCmd = 'controller' then
      begin
        ReadLn(LName);
        ReadLn(LKind);
        ReadLn(LEvent);
        ReadLn(LData);
        ReadLn(LId);
        ReadLn(LComment);
        if LKind = 'message' then
          RunController(LName, ssMessage, FromHex(LEvent), FromHex(LData),
            FromHex(LId), FromHex(LComment))
        else if LKind = 'comment' then
          RunController(LName, ssComment, FromHex(LEvent), FromHex(LData),
            FromHex(LId), FromHex(LComment))
        else
          raise Exception.Create('bad kind');
      end
      else if LCmd = 'writer' then
      begin
        ReadLn(LName);
        ReadLn(LOp);
        ReadLn(LEvent);
        ReadLn(LData);
        ReadLn(LId);
        ReadLn(LComment);
        RunWriter(LName, LOp, FromHex(LEvent), FromHex(LData), FromHex(LId),
          FromHex(LComment));
      end
      else if LCmd = 'chat' then
      begin
        ReadLn(LName);
        ReadLn(LWhich);
        ReadLn(LData);
        RunChat(LName, FromHex(LData), LWhich);
      end
      else if LCmd = 'quit' then
        Break
      else
        raise Exception.Create('bad command ' + LCmd);
    end;
  finally
    LConnection.Free;
  end;
end.
"""


def hx(text: str) -> str:
    return "".join("%04X" % ord(ch) for ch in text)


def unhx(text: str) -> str:
    text = text.strip()
    if text == "":
        return ""
    return "".join(chr(int(text[i : i + 4], 16)) for i in range(0, len(text), 4))


class CaseResult:
    def __init__(self, name: str, raised: str, output: str, events: list):
        self.name = name
        self.raised = raised
        self.output = output
        self.events = events


def compile_and_run(script: str, commands: str) -> list:
    fpc = "fpc"
    with tempfile.TemporaryDirectory(prefix="sse-cr-") as tmp:
        src = Path(tmp) / "sse_cr_harness.pas"
        src.write_text(script, encoding="utf-8")
        binary = Path(tmp) / "sse_cr_harness"
        compiled = subprocess.run(
            [fpc, "-Mdelphi", "-o" + str(binary), str(src)],
            capture_output=True,
            text=True,
        )
        if compiled.returncode != 0:
            sys.stderr.write(compiled.stdout)
            sys.stderr.write(compiled.stderr)
            raise RuntimeError("Free Pascal rejected the harness")
        ran = subprocess.run(
            [str(binary)],
            input=commands,
            capture_output=True,
            text=True,
        )
        if ran.returncode != 0:
            sys.stderr.write(ran.stdout)
            sys.stderr.write(ran.stderr)
            raise RuntimeError("harness exited %d" % ran.returncode)
        return parse_report(ran.stdout)


def parse_report(text: str) -> list:
    results = []
    current = None
    for line in text.splitlines():
        if line.startswith("CASE "):
            current = CaseResult(line[5:], "", "", [])
            results.append(current)
        elif current is None:
            continue
        elif line.startswith("RAISED "):
            current.raised = unhx(line[7:])
        elif line.startswith("OUTPUT "):
            current.output = unhx(line[7:])
        elif line.startswith("EVENT "):
            ident, event, data = line[6:].split(" ")
            current.events.append((unhx(ident), unhx(event), unhx(data)))
        elif line == "ENDCASE":
            current = None
    return results


def stripped(text: str) -> str:
    return text.replace("\r", "").replace("\n", "")


def refused_clean(result: CaseResult) -> bool:
    return result.raised != "" and result.output == "" and result.events == []


def assert_control(result: CaseResult) -> None:
    if result.raised:
        raise AssertionError("%s raised %s" % (result.name, result.raised))
    if result.events != [("", "chat", "hello\nworld")]:
        raise AssertionError(
            "%s control round-trip failed: %r" % (result.name, result.events)
        )


def assert_data_split(result: CaseResult) -> None:
    """A bare CR inside data is a line break, re-framed as data fields."""
    if result.raised or result.events != [("", "chat", "alpha\nbeta")]:
        raise AssertionError(
            "%s did not split data on CR: raised=%r events=%r output=%r"
            % (result.name, result.raised, result.events, result.output)
        )
    if "\r" in result.output:
        raise AssertionError("%s left a carriage return in the frame" % result.name)


def assert_message_contained(result: CaseResult, event: str, ident: str) -> None:
    if refused_clean(result):
        return
    if result.raised and result.output != "":
        raise AssertionError(
            "%s wrote bytes before refusing: %r" % (result.name, result.output)
        )
    if len(result.events) != 1:
        raise AssertionError(
            "%s dispatched %d events: %r" % (result.name, len(result.events), result.events)
        )
    got_id, got_event, _data = result.events[0]
    if "\r" in got_event or "\n" in got_event or "\r" in got_id or "\n" in got_id:
        raise AssertionError("%s left a line break in the event name or id" % result.name)
    if got_event == EVIL_EVENT or got_id == EVIL_ID:
        raise AssertionError(
            "%s injected a new field: %r" % (result.name, result.events)
        )
    if got_event not in (stripped(event), event.split("\r")[0].split("\n")[0]):
        raise AssertionError(
            "%s event name %r is neither the stripped name nor the prefix"
            % (result.name, got_event)
        )
    if got_id not in (stripped(ident), ident.split("\r")[0].split("\n")[0]):
        raise AssertionError(
            "%s id %r is neither the stripped id nor the prefix" % (result.name, got_id)
        )


def assert_comment_contained(result: CaseResult) -> None:
    if refused_clean(result):
        return
    if result.raised and result.output != "":
        raise AssertionError(
            "%s wrote bytes before refusing: %r" % (result.name, result.output)
        )
    if result.events:
        raise AssertionError(
            "%s comment dispatched an event: %r" % (result.name, result.events)
        )


def commands() -> str:
    evil_data = (
        "hello\r\revent: %s\rdata: %s\r" % (EVIL_EVENT, EVIL_DATA)
    )
    evil_event = "chat\r\revent: %s\rdata: %s" % (EVIL_EVENT, EVIL_DATA)
    evil_id = "1\r\nevent: %s\ndata: %s\r\n" % (EVIL_EVENT, EVIL_DATA)
    evil_comment = "note\r\nevent: %s\ndata: %s\n" % (EVIL_EVENT, EVIL_DATA)
    lines = []

    def add(*parts: str) -> None:
        lines.extend(parts)

    add(
        "controller",
        "controller-plain",
        "message",
        hx("chat"),
        hx("hello\nworld"),
        hx(""),
        hx(""),
    )
    add(
        "writer",
        "writer-plain",
        "send",
        hx("chat"),
        hx("hello\nworld"),
        hx(""),
        hx(""),
    )
    add(
        "controller",
        "controller-data-cr",
        "message",
        hx("chat"),
        hx("alpha\rbeta"),
        hx(""),
        hx(""),
    )
    add(
        "writer",
        "writer-data-cr",
        "send",
        hx("chat"),
        hx("alpha\rbeta"),
        hx(""),
        hx(""),
    )
    add(
        "writer",
        "writer-data-only-cr",
        "data",
        hx(""),
        hx("alpha\rbeta"),
        hx(""),
        hx(""),
    )
    add(
        "controller",
        "controller-data-breakout",
        "message",
        hx("chat"),
        hx(evil_data),
        hx("7"),
        hx(""),
    )
    add(
        "writer",
        "writer-data-breakout",
        "send",
        hx("chat"),
        hx(evil_data),
        hx("7"),
        hx(""),
    )
    add(
        "controller",
        "controller-event-breakout",
        "message",
        hx(evil_event),
        hx("ok"),
        hx("7"),
        hx(""),
    )
    add(
        "writer",
        "writer-event-breakout",
        "send",
        hx(evil_event),
        hx("ok"),
        hx("7"),
        hx(""),
    )
    add(
        "controller",
        "controller-id-breakout",
        "message",
        hx("chat"),
        hx("ok"),
        hx(evil_id),
        hx(""),
    )
    add(
        "writer",
        "writer-id-breakout",
        "send",
        hx("chat"),
        hx("ok"),
        hx(evil_id),
        hx(""),
    )
    add(
        "controller",
        "controller-comment-breakout",
        "comment",
        hx(""),
        hx(""),
        hx(""),
        hx(evil_comment),
    )
    add(
        "writer",
        "writer-comment-breakout",
        "comment",
        hx(""),
        hx(""),
        hx(""),
        hx(evil_comment),
    )
    username = "x\r\revent: %s\rdata: %s\r" % (EVIL_EVENT, EVIL_DATA)
    add("chat", "chat-join-username", "join", hx(username))
    add("chat", "chat-leave-username", "leave", hx(username))
    add("quit")
    return "\n".join(lines) + "\n"


def main() -> int:
    harness = build_harness()
    results = {item.name: item for item in compile_and_run(harness, commands())}
    expected = [
        "controller-plain",
        "writer-plain",
        "controller-data-cr",
        "writer-data-cr",
        "writer-data-only-cr",
        "controller-data-breakout",
        "writer-data-breakout",
        "controller-event-breakout",
        "writer-event-breakout",
        "controller-id-breakout",
        "writer-id-breakout",
        "controller-comment-breakout",
        "writer-comment-breakout",
        "chat-join-username",
        "chat-leave-username",
    ]
    missing = [name for name in expected if name not in results]
    if missing:
        raise AssertionError("harness did not report " + ", ".join(missing))

    failures = []

    def check(name: str, fn) -> None:
        try:
            fn(results[name])
        except AssertionError as exc:
            failures.append(str(exc))

    check("controller-plain", assert_control)
    check("writer-plain", assert_control)
    if failures:
        sys.stderr.write("Harness does not round-trip a normal event:\n")
        sys.stderr.write("\n".join(failures) + "\n")
        return 2

    check("controller-data-cr", assert_data_split)
    check("writer-data-cr", assert_data_split)
    # The data-only overload has an empty event name.
    def data_only(result: CaseResult) -> None:
        if result.raised or result.events != [("", "", "alpha\nbeta")]:
            raise AssertionError(
                "writer-data-only-cr did not split data on CR: %r" % (result.events,)
            )
        if "\r" in result.output:
            raise AssertionError("writer-data-only-cr left a carriage return in the frame")

    check("writer-data-only-cr", data_only)
    check(
        "controller-data-breakout",
        lambda r: assert_message_contained(r, "chat", "7"),
    )
    check(
        "writer-data-breakout",
        lambda r: assert_message_contained(r, "chat", "7"),
    )
    evil_event = "chat\r\revent: %s\rdata: %s" % (EVIL_EVENT, EVIL_DATA)
    check(
        "controller-event-breakout",
        lambda r: assert_message_contained(r, evil_event, "7"),
    )
    check(
        "writer-event-breakout",
        lambda r: assert_message_contained(r, evil_event, "7"),
    )
    evil_id = "1\r\nevent: %s\ndata: %s\r\n" % (EVIL_EVENT, EVIL_DATA)
    check(
        "controller-id-breakout",
        lambda r: assert_message_contained(r, "chat", evil_id),
    )
    check(
        "writer-id-breakout",
        lambda r: assert_message_contained(r, "chat", evil_id),
    )
    check("controller-comment-breakout", assert_comment_contained)
    check("writer-comment-breakout", assert_comment_contained)

    def chat(result: CaseResult) -> None:
        assert_message_contained(result, "system", "")
        if result.events:
            _ident, name, _data = result.events[0]
            if name == EVIL_EVENT:
                raise AssertionError("%s forged a system subscriber event" % result.name)

    check("chat-join-username", chat)
    check("chat-leave-username", chat)

    if failures:
        sys.stderr.write(
            "SSE framing still lets caller text inject a new event field:\n"
        )
        sys.stderr.write("\n".join(failures) + "\n")
        return 1
    print("ok: %d cases" % len(expected))
    return 0


if __name__ == "__main__":
    sys.exit(main())
