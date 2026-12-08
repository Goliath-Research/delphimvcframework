unit JSONRPCProxyHeaderInjectionTestsU;

interface

uses
  DUnitX.TestFramework,
  System.Classes,
  System.SysUtils,
  Web.HTTPApp,
  MVCFramework,
  MVCFramework.Commons,
  MVCFramework.JSONRPC,
  MVCFramework.Server,
  MVCFramework.Server.Impl,
  MVCFramework.Server.Intf;

type
  TProxyHeaderWebModule = class(TWebModule)
    procedure WebModuleCreate(Sender: TObject);
    procedure WebModuleDestroy(Sender: TObject);
  private
    FMVC: TMVCEngine;
  end;

  [TestFixture]
  TJSONRPCProxyContentTypeHeaderIndyTests = class
  private
    FEngine: TMVCEngine;
    FServer: IMVCIndyServer;
  public
    [SetupFixture]
    procedure Setup;
    [TearDownFixture]
    procedure TearDown;
    [Test]
    procedure Indy_RejectsPercentEncodedCRLFInContentType;
    [Test]
    procedure Indy_RejectsPercentEncodedLFInContentType;
    [Test]
    procedure Indy_RejectsPercentEncodedCRInContentType;
    [Test]
    procedure Indy_RejectsOtherControlCharactersInContentType;
    [Test]
    procedure Indy_AcceptsPlainMediaType;
  end;

  [TestFixture]
  TJSONRPCProxyContentTypeHeaderWebBrokerTests = class
  private
    FListener: IMVCListener;
  public
    [SetupFixture]
    procedure Setup;
    [TearDownFixture]
    procedure TearDown;
    [Test]
    procedure WebBroker_RejectsPercentEncodedCRLFInContentType;
    [Test]
    procedure WebBroker_RejectsPercentEncodedLFInContentType;
    [Test]
    procedure WebBroker_RejectsPercentEncodedCRInContentType;
    [Test]
    procedure WebBroker_RejectsOtherControlCharactersInContentType;
    [Test]
    procedure WebBroker_AcceptsPlainMediaType;
  end;

implementation

uses
  System.Rtti,
  IdTCPClient,
  IdGlobal;

{$R *.dfm}

const
  INDY_PORT = 15941;
  WEBBROKER_PORT = 15942;
  PROXY_BODY = 'proxy';

type
  TProxyTarget = class
  public
    function Ping: string;
  end;

  TTestProxyGenerator = class(TJSONRPCProxyGenerator)
  public
    procedure VisitMethod(const aRTTIMethod: TRTTIMethod); override;
    function GetCode: string; override;
  end;

function TProxyTarget.Ping: string;
begin
  Result := 'pong';
end;

procedure TTestProxyGenerator.VisitMethod(const aRTTIMethod: TRTTIMethod);
begin
end;

function TTestProxyGenerator.GetCode: string;
begin
  Result := PROXY_BODY;
end;

procedure TProxyHeaderWebModule.WebModuleCreate(Sender: TObject);
begin
  FMVC := TMVCEngine.Create(Self);
  FMVC.PublishObject(
    function: TObject
    begin
      Result := TProxyTarget.Create;
    end, '/jsonrpc');
end;

procedure TProxyHeaderWebModule.WebModuleDestroy(Sender: TObject);
begin
  FMVC.Free;
end;

function BytesContain(const ABytes: TBytes; const AText: AnsiString): Boolean;
var
  I, J: Integer;
begin
  Result := False;
  if (Length(AText) = 0) or (Length(ABytes) < Length(AText)) then
    Exit;
  for I := 0 to Length(ABytes) - Length(AText) do
  begin
    Result := True;
    for J := 1 to Length(AText) do
    begin
      if ABytes[I + J - 1] <> Ord(AText[J]) then
      begin
        Result := False;
        Break;
      end;
    end;
    if Result then
      Exit;
  end;
end;

function HeaderTerminatorSeen(const ABuf: TBytes): Boolean;
var
  lLast: Integer;
begin
  Result := False;
  lLast := Length(ABuf) - 1;
  if lLast < 3 then
    Exit;
  Result := (ABuf[lLast - 3] = 13) and (ABuf[lLast - 2] = 10) and
    (ABuf[lLast - 1] = 13) and (ABuf[lLast] = 10);
end;

function ReadHeaderBlock(const APort: Integer; const AQuery: string): TBytes;
var
  lTcp: TIdTCPClient;
  lBuf: TBytes;
  lByte: Byte;
begin
  lTcp := TIdTCPClient.Create(nil);
  try
    lTcp.Host := '127.0.0.1';
    lTcp.Port := APort;
    lTcp.ConnectTimeout := 5000;
    lTcp.ReadTimeout := 5000;
    lTcp.Connect;
    try
      lTcp.IOHandler.WriteLn('GET /jsonrpc/proxy?' + AQuery + ' HTTP/1.1');
      lTcp.IOHandler.WriteLn('Host: localhost');
      lTcp.IOHandler.WriteLn('Connection: close');
      lTcp.IOHandler.WriteLn('');
      SetLength(lBuf, 0);
      repeat
        lByte := lTcp.IOHandler.ReadByte;
        SetLength(lBuf, Length(lBuf) + 1);
        lBuf[High(lBuf)] := lByte;
        if Length(lBuf) > 65536 then
          Assert.Fail('response header block did not end');
      until HeaderTerminatorSeen(lBuf);
      Result := lBuf;
    finally
      lTcp.Disconnect;
    end;
  finally
    lTcp.Free;
  end;
end;

function ReadResponse(const APort: Integer; const AQuery: string;
  out AHeaderText, ABody: string): TBytes;
var
  lTcp: TIdTCPClient;
  lBuf: TBytes;
  lByte: Byte;
  lHeaders: string;
  lContentLength: Integer;
  lBodyBytes: TIdBytes;
  I: Integer;
  lLine: string;
  lHeaderLine: string;
  lLines: TArray<string>;
begin
  lTcp := TIdTCPClient.Create(nil);
  try
    lTcp.Host := '127.0.0.1';
    lTcp.Port := APort;
    lTcp.ConnectTimeout := 5000;
    lTcp.ReadTimeout := 5000;
    lTcp.Connect;
    try
      lTcp.IOHandler.WriteLn('GET /jsonrpc/proxy?' + AQuery + ' HTTP/1.1');
      lTcp.IOHandler.WriteLn('Host: localhost');
      lTcp.IOHandler.WriteLn('Connection: close');
      lTcp.IOHandler.WriteLn('');
      SetLength(lBuf, 0);
      repeat
        lByte := lTcp.IOHandler.ReadByte;
        SetLength(lBuf, Length(lBuf) + 1);
        lBuf[High(lBuf)] := lByte;
        if Length(lBuf) > 65536 then
          Assert.Fail('response header block did not end');
      until HeaderTerminatorSeen(lBuf);
      Result := lBuf;
      lHeaders := TEncoding.ASCII.GetString(lBuf);
      AHeaderText := lHeaders;
      lContentLength := 0;
      lLines := lHeaders.Split([#10]);
      for lLine in lLines do
      begin
        lHeaderLine := lLine;
        if lHeaderLine.EndsWith(#13) then
          lHeaderLine := Copy(lHeaderLine, 1, Length(lHeaderLine) - 1);
        if lHeaderLine.StartsWith('Content-Length:', True) then
          lContentLength := StrToIntDef(Trim(Copy(lHeaderLine, Pos(':', lHeaderLine) + 1, MaxInt)), 0);
      end;
      ABody := '';
      if lContentLength > 0 then
      begin
        lTcp.IOHandler.ReadBytes(lBodyBytes, lContentLength, False);
        SetLength(ABody, lContentLength);
        for I := 0 to lContentLength - 1 do
          ABody[I + 1] := Char(lBodyBytes[I]);
      end;
    finally
      lTcp.Disconnect;
    end;
  finally
    lTcp.Free;
  end;
end;

procedure AssertHeaderBlockDoesNotCarryInjection(const AHeaderBytes: TBytes;
  const AMarker: AnsiString);
var
  I: Integer;
begin
  Assert.IsFalse(BytesContain(AHeaderBytes, AMarker),
    'response header block contains injected marker ' + string(AMarker) +
    ' from the content-type query parameter');
  I := 0;
  while I <= High(AHeaderBytes) do
  begin
    if (AHeaderBytes[I] = 13) and (I < High(AHeaderBytes)) and (AHeaderBytes[I + 1] = 10) then
    begin
      Inc(I, 2);
      Continue;
    end;
    if AHeaderBytes[I] < 32 then
      Assert.Fail('response header block contains a control character from content-type');
    Inc(I);
  end;
end;

procedure AssertProxyRejectsContentType(const APort: Integer; const AQuery, AMarker: string);
var
  lHeaders: TBytes;
begin
  lHeaders := ReadHeaderBlock(APort, AQuery);
  AssertHeaderBlockDoesNotCarryInjection(lHeaders, AnsiString(AMarker));
end;

procedure AssertProxyAcceptsPlainMediaType(const APort: Integer);
var
  lHeaders: TBytes;
  lHeaderText: string;
  lBody: string;
begin
  lHeaders := ReadResponse(APort, 'language=delphi&content-type=text/plain', lHeaderText, lBody);
  Assert.IsTrue(lHeaderText.StartsWith('HTTP/1.1 200'), lHeaderText);
  Assert.IsTrue(lHeaderText.ToLower.Contains('text/plain'), lHeaderText);
  Assert.AreEqual(PROXY_BODY, lBody);
  AssertHeaderBlockDoesNotCarryInjection(lHeaders, 'Set-Cookie:');
end;

{ TJSONRPCProxyContentTypeHeaderIndyTests }

procedure TJSONRPCProxyContentTypeHeaderIndyTests.Setup;
begin
  FEngine := TMVCEngine.Create(nil);
  FEngine.PublishObject(
    function: TObject
    begin
      Result := TProxyTarget.Create;
    end, '/jsonrpc');
  FServer := TMVCIndyServer.Create(FEngine);
  FServer.Listen(INDY_PORT, '127.0.0.1');
end;

procedure TJSONRPCProxyContentTypeHeaderIndyTests.TearDown;
begin
  if Assigned(FServer) then
    FServer.Stop;
  FServer := nil;
  FreeAndNil(FEngine);
end;

procedure TJSONRPCProxyContentTypeHeaderIndyTests.Indy_RejectsPercentEncodedCRLFInContentType;
begin
  AssertProxyRejectsContentType(INDY_PORT,
    'language=delphi&content-type=text/plain%0D%0ASet-Cookie:%20pwned=1',
    'Set-Cookie:');
end;

procedure TJSONRPCProxyContentTypeHeaderIndyTests.Indy_RejectsPercentEncodedLFInContentType;
begin
  AssertProxyRejectsContentType(INDY_PORT,
    'language=delphi&content-type=text/plain%0aX-Injected:%20yes',
    'X-Injected:');
end;

procedure TJSONRPCProxyContentTypeHeaderIndyTests.Indy_RejectsPercentEncodedCRInContentType;
begin
  AssertProxyRejectsContentType(INDY_PORT,
    'language=delphi&content-type=text/plain%0dX-Injected:%20yes',
    'X-Injected:');
end;

procedure TJSONRPCProxyContentTypeHeaderIndyTests.Indy_RejectsOtherControlCharactersInContentType;
begin
  AssertProxyRejectsContentType(INDY_PORT,
    'language=delphi&content-type=text/plain%0bextra',
    'X-Injected:');
end;

procedure TJSONRPCProxyContentTypeHeaderIndyTests.Indy_AcceptsPlainMediaType;
begin
  AssertProxyAcceptsPlainMediaType(INDY_PORT);
end;

{ TJSONRPCProxyContentTypeHeaderWebBrokerTests }

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.Setup;
begin
  FListener := TMVCListener.Create(
    TMVCListenerProperties.New
      .SetName('jsonrpc-proxy-header-injection')
      .SetPort(WEBBROKER_PORT)
      .SetMaxConnections(16)
      .SetWebModuleClass(TProxyHeaderWebModule));
  FListener.Start;
end;

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.TearDown;
begin
  if Assigned(FListener) then
    FListener.Stop;
  FListener := nil;
end;

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.WebBroker_RejectsPercentEncodedCRLFInContentType;
begin
  AssertProxyRejectsContentType(WEBBROKER_PORT,
    'language=delphi&content-type=text/plain%0D%0ASet-Cookie:%20pwned=1',
    'Set-Cookie:');
end;

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.WebBroker_RejectsPercentEncodedLFInContentType;
begin
  AssertProxyRejectsContentType(WEBBROKER_PORT,
    'language=delphi&content-type=text/plain%0aX-Injected:%20yes',
    'X-Injected:');
end;

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.WebBroker_RejectsPercentEncodedCRInContentType;
begin
  AssertProxyRejectsContentType(WEBBROKER_PORT,
    'language=delphi&content-type=text/plain%0dX-Injected:%20yes',
    'X-Injected:');
end;

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.WebBroker_RejectsOtherControlCharactersInContentType;
begin
  AssertProxyRejectsContentType(WEBBROKER_PORT,
    'language=delphi&content-type=text/plain%0bextra',
    'X-Injected:');
end;

procedure TJSONRPCProxyContentTypeHeaderWebBrokerTests.WebBroker_AcceptsPlainMediaType;
begin
  AssertProxyAcceptsPlainMediaType(WEBBROKER_PORT);
end;

initialization

  RegisterJSONRPCProxyGenerator('delphi', TTestProxyGenerator);
  TDUnitX.RegisterTestFixture(TJSONRPCProxyContentTypeHeaderIndyTests);
  TDUnitX.RegisterTestFixture(TJSONRPCProxyContentTypeHeaderWebBrokerTests);

end.
