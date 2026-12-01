// e78flash_bridge.exe -- 32-bit SAE J2534 raw CAN + ISO-TP bridge for GM ACDelco E78
//
// Copyright (C) 2026
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE.
//
// Why a 32-bit helper process:
//   Most Windows J2534 PassThru vendor drivers (including Bosch MDI BVTX4J32.dll)
//   are 32-bit (x86) DLLs and cannot be loaded directly from 64-bit Python.
//   This helper loads the J2534 DLL dynamically (via --dll=<path>, or auto-discovered
//   from HKLM\SOFTWARE\PassThruSupport.04.04) and exposes a line-based ISO-TP protocol
//   over stdin/stdout.
//
// Commands (UTF-8, one per line):
//   VBATT                              -> OK VBATT <millivolts>
//   FLUSH                              -> OK FLUSH <dropped_frames>
//   SEND <txId> <rxId> <hex...>        -> OK SEND  (or ERR <code> <msg>)
//   RECV <rxId> <fcId> <timeoutMs>     -> RX <rxId> <hex...> \n OK RECV  (or ERR 9 recv)
//   RAWTX <canId> <hex...>             -> OK RAWTX  (raw <=8 B CAN frame, no ISO-TP)
//   RAWRX <canId|ANY> <timeoutMs>      -> RX <canId> <hex...> \n OK RAWRX  (or ERR 9 rawrx)
//   QUIT                               -> OK BYE
//
// Build:
//   .\build_bridge.ps1

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

class E78FlashBridge
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    const uint LOAD_WITH_ALTERED_SEARCH_PATH = 0x00000008;

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruOpen(IntPtr pName, out uint pDeviceID);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruClose(uint DeviceID);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruConnect(uint DeviceID, uint ProtocolID, uint Flags, uint BaudRate, out uint pChannelID);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruDisconnect(uint ChannelID);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruIoctl(uint Handle, uint IoctlID, IntPtr pInput, IntPtr pOutput);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruReadMsgs(uint ChannelID, IntPtr pMsg, ref uint pNumMsgs, uint Timeout);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruWriteMsgs(uint ChannelID, IntPtr pMsg, ref uint pNumMsgs, uint Timeout);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int FnPassThruStartMsgFilter(uint ChannelID, uint FilterType,
        IntPtr pMaskMsg, IntPtr pPatternMsg, IntPtr pFlowControlMsg, out uint pFilterID);

    static FnPassThruOpen PassThruOpen;
    static FnPassThruClose PassThruClose;
    static FnPassThruConnect PassThruConnect;
    static FnPassThruDisconnect PassThruDisconnect;
    static FnPassThruIoctl PassThruIoctl;
    static FnPassThruReadMsgs PassThruReadMsgs;
    static FnPassThruWriteMsgs PassThruWriteMsgs;
    static FnPassThruStartMsgFilter PassThruStartMsgFilter;

    const uint CAN = 5;
    const uint PASS_FILTER = 1;
    const uint READ_VBATT = 0x00000003;
    const uint CLEAR_RX_BUFFER = 0x00000008;
    const uint CLEAR_MSG_FILTERS = 0x00000006;

    const int DATA_SIZE = 4128;
    const int CAN_FRAME = 8;
    const int TX_BATCH = 4;

    [StructLayout(LayoutKind.Sequential)]
    struct PASSTHRU_MSG
    {
        public uint ProtocolID;
        public uint RxStatus;
        public uint TxFlags;
        public uint Timestamp;
        public uint DataSize;
        public uint ExtraDataIndex;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = DATA_SIZE)]
        public byte[] Data;
    }

    static uint _dev;
    static uint _chan;
    static bool _connected;
    static int _stminFloorMs = 0;

    static readonly int _msgSize = Marshal.SizeOf(typeof(PASSTHRU_MSG));
    static readonly byte[] _zeroMsg = new byte[Marshal.SizeOf(typeof(PASSTHRU_MSG))];
    static IntPtr _txPtr = IntPtr.Zero;
    static IntPtr _txBatchPtr = IntPtr.Zero;
    static IntPtr _rxPtr = IntPtr.Zero;

    static T Bind<T>(IntPtr hMod, string name) where T : class
    {
        IntPtr p = GetProcAddress(hMod, name);
        if (p == IntPtr.Zero)
            throw new EntryPointNotFoundException("J2534 export missing: " + name);
        return Marshal.GetDelegateForFunctionPointer(p, typeof(T)) as T;
    }

    static string DiscoverJ2534Dll()
    {
        // 1. Local BVTX4J32.dll next to the bridge executable
        string localMdi = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "BVTX4J32.dll");
        if (File.Exists(localMdi)) return localMdi;

        // 2. Registered 32-bit J2534 PassThru drivers (prefer CAN-capable entries)
        string fallback = null;
        try
        {
            using (RegistryKey root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\PassThruSupport.04.04"))
            {
                if (root != null)
                {
                    foreach (string sub in root.GetSubKeyNames())
                    {
                        using (RegistryKey k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            string lib = k.GetValue("FunctionLibrary") as string;
                            if (string.IsNullOrEmpty(lib) || !File.Exists(lib)) continue;
                            object canVal = k.GetValue("CAN");
                            if (canVal != null && Convert.ToInt32(canVal) != 0) return lib;
                            if (fallback == null) fallback = lib;
                        }
                    }
                }
            }
        }
        catch { }

        return fallback;
    }

    static void LoadJ2534(string dllPath)
    {
        if (string.IsNullOrEmpty(dllPath))
            dllPath = DiscoverJ2534Dll();
        if (string.IsNullOrEmpty(dllPath) || !File.Exists(dllPath))
            throw new FileNotFoundException("No J2534 PassThru DLL found. Pass --dll=<path> or install a 32-bit J2534 driver.");

        IntPtr hMod = LoadLibraryEx(dllPath, IntPtr.Zero, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (hMod == IntPtr.Zero)
            throw new InvalidOperationException("LoadLibraryEx failed for " + dllPath + " (Win32 error " + Marshal.GetLastWin32Error() + ")");

        PassThruOpen = Bind<FnPassThruOpen>(hMod, "PassThruOpen");
        PassThruClose = Bind<FnPassThruClose>(hMod, "PassThruClose");
        PassThruConnect = Bind<FnPassThruConnect>(hMod, "PassThruConnect");
        PassThruDisconnect = Bind<FnPassThruDisconnect>(hMod, "PassThruDisconnect");
        PassThruIoctl = Bind<FnPassThruIoctl>(hMod, "PassThruIoctl");
        PassThruReadMsgs = Bind<FnPassThruReadMsgs>(hMod, "PassThruReadMsgs");
        PassThruWriteMsgs = Bind<FnPassThruWriteMsgs>(hMod, "PassThruWriteMsgs");
        PassThruStartMsgFilter = Bind<FnPassThruStartMsgFilter>(hMod, "PassThruStartMsgFilter");
    }

    static IntPtr AllocMsg()
    {
        IntPtr p = Marshal.AllocHGlobal(_msgSize);
        Marshal.Copy(_zeroMsg, 0, p, _msgSize);
        return p;
    }

    static void Say(string s) { Console.Out.Write(s + "\r\n"); }
    static void SayNow(string s) { Console.Out.Write(s + "\r\n"); Console.Out.Flush(); }
    static void Err(int code, string text) { SayNow("ERR " + code + (string.IsNullOrEmpty(text) ? "" : " " + text)); }

    static void PutMsg(IntPtr p, uint canId, byte[] payload, int offset, int count)
    {
        Marshal.Copy(_zeroMsg, 0, p, _msgSize);
        Marshal.WriteInt32(p, 0, (int)CAN);
        Marshal.WriteInt32(p, 8, 0);
        if (count > DATA_SIZE - 4) count = DATA_SIZE - 4;
        Marshal.WriteInt32(p, 16, 4 + count);
        Marshal.WriteByte(p, 24, (byte)((canId >> 24) & 0xFF));
        Marshal.WriteByte(p, 25, (byte)((canId >> 16) & 0xFF));
        Marshal.WriteByte(p, 26, (byte)((canId >>  8) & 0xFF));
        Marshal.WriteByte(p, 27, (byte)( canId        & 0xFF));
        if (count > 0) Marshal.Copy(payload, offset, IntPtr.Add(p, 28), count);
    }

    static bool ParseMsg(IntPtr p, out uint canId, out byte[] data)
    {
        canId = 0;
        data = new byte[0];
        int dataSize = Marshal.ReadInt32(p, 16);
        if (dataSize < 4) return false;
        canId = ((uint)Marshal.ReadByte(p, 24) << 24) |
                ((uint)Marshal.ReadByte(p, 25) << 16) |
                ((uint)Marshal.ReadByte(p, 26) <<  8) |
                 (uint)Marshal.ReadByte(p, 27);
        int len = Math.Min(dataSize - 4, DATA_SIZE - 4);
        data = new byte[len];
        if (len > 0) Marshal.Copy(IntPtr.Add(p, 28), data, 0, len);
        return true;
    }

    static byte[] ParseHex(string s)
    {
        if (string.IsNullOrEmpty(s)) return new byte[0];
        string[] parts = s.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        byte[] outb = new byte[parts.Length];
        for (int i = 0; i < parts.Length; i++)
            outb[i] = byte.Parse(parts[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        return outb;
    }

    static string ToHex(byte[] b, int offset, int count)
    {
        StringBuilder sb = new StringBuilder(count * 3);
        for (int i = 0; i < count; i++)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(b[offset + i].ToString("X2"));
        }
        return sb.ToString();
    }

    static int OpenChannel(uint baud, uint respId, bool acceptAll)
    {
        _txPtr = AllocMsg();
        _txBatchPtr = Marshal.AllocHGlobal(_msgSize * TX_BATCH);
        _rxPtr = AllocMsg();

        int r = PassThruOpen(IntPtr.Zero, out _dev);
        if (r != 0) return r;

        r = PassThruConnect(_dev, CAN, 0, baud, out _chan);
        if (r != 0) return r;
        _connected = true;

        IntPtr maskMsg = AllocMsg();
        IntPtr patMsg = AllocMsg();
        try
        {
            PutMsg(maskMsg, acceptAll ? 0x00000000u : 0xFFFFFFFFu, new byte[0], 0, 0);
            PutMsg(patMsg, acceptAll ? 0x00000000u : respId, new byte[0], 0, 0);
            uint fid;
            int rf = PassThruStartMsgFilter(_chan, PASS_FILTER, maskMsg, patMsg, IntPtr.Zero, out fid);
            if (rf != 0) return rf;
        }
        finally
        {
            Marshal.FreeHGlobal(maskMsg);
            Marshal.FreeHGlobal(patMsg);
        }
        return 0;
    }

    static bool ReadRawFrame(bool anyId, uint expectedRxId, int timeoutMs, out uint gotId, out byte[] data)
    {
        gotId = 0;
        data = new byte[0];
        int start = Environment.TickCount;
        while (true)
        {
            int rem = timeoutMs - unchecked(Environment.TickCount - start);
            if (rem <= 0) return false;
            uint n = 1;
            int r = PassThruReadMsgs(_chan, _rxPtr, ref n, (uint)rem);
            if (r != 0 || n == 0) return false;
            if (!ParseMsg(_rxPtr, out gotId, out data)) continue;
            if ((anyId || gotId == expectedRxId) && data.Length > 0) return true;
        }
    }

    static int SendFrame(uint canId, byte[] frame)
    {
        PutMsg(_txPtr, canId, frame, 0, frame.Length);
        uint n = 1;
        return PassThruWriteMsgs(_chan, _txPtr, ref n, 500);
    }

    static bool ReadFrameFor(uint expectedRxId, int timeoutMs, out byte[] data)
    {
        data = new byte[0];
        int start = Environment.TickCount;
        while (true)
        {
            int rem = timeoutMs - unchecked(Environment.TickCount - start);
            if (rem <= 0) return false;
            uint n = 1;
            int r = PassThruReadMsgs(_chan, _rxPtr, ref n, (uint)rem);
            if (r != 0 || n == 0) return false;
            uint cid;
            if (!ParseMsg(_rxPtr, out cid, out data)) continue;
            if (cid == expectedRxId && data.Length > 0) return true;
        }
    }

    static int StMinMicros(byte stmin)
    {
        int us = 0;
        if (stmin > 0 && stmin <= 0x7F) us = stmin * 1000;
        else if (stmin >= 0xF1 && stmin <= 0xF9) us = (stmin - 0xF0) * 100;
        int floorUs = _stminFloorMs * 1000;
        return (us < floorUs) ? floorUs : us;
    }

    static void WaitMicros(int us)
    {
        if (us <= 0) return;
        if (us >= 20000)
        {
            Thread.Sleep(us / 1000);
            return;
        }
        long ticks = (long)(us * (Stopwatch.Frequency / 1000000.0));
        long t0 = Stopwatch.GetTimestamp();
        while ((Stopwatch.GetTimestamp() - t0) < ticks)
        {
            Thread.SpinWait(64);
        }
    }

    static int RawSendIsoTp(uint txId, uint rxId, byte[] payload)
    {
        int total = payload.Length;
        if (total == 0 || total > 4095) return -2;

        if (total <= 7)
        {
            byte[] sf = new byte[CAN_FRAME];
            sf[0] = (byte)total;
            Array.Copy(payload, 0, sf, 1, total);
            return SendFrame(txId, sf);
        }

        byte[] ff = new byte[CAN_FRAME];
        ff[0] = (byte)(0x10 | ((total >> 8) & 0x0F));
        ff[1] = (byte)(total & 0xFF);
        Array.Copy(payload, 0, ff, 2, 6);
        int w = SendFrame(txId, ff);
        if (w != 0) return w;

        int bs = 0;
        byte stmin = 0;
        int waitStart = Environment.TickCount;
        while (true)
        {
            int rem = 2000 - unchecked(Environment.TickCount - waitStart);
            if (rem <= 0) return 9;
            byte[] fc;
            if (!ReadFrameFor(rxId, rem, out fc)) return 9;
            if ((fc[0] & 0xF0) != 0x30) continue;
            byte fs = (byte)(fc[0] & 0x0F);
            if (fs == 0)
            {
                bs = (fc.Length > 1) ? fc[1] : 0;
                stmin = (fc.Length > 2) ? fc[2] : (byte)0;
                break;
            }
            if (fs == 1) { waitStart = Environment.TickCount; continue; }
            return 23;
        }

        int sent = 6, seq = 1, inBlock = 0;
        byte[] cf = new byte[CAN_FRAME];
        while (sent < total)
        {
            int stUs = StMinMicros(stmin);
            if (stUs == 0)
            {
                // Batch consecutive frames into a single PassThruWriteMsgs call
                int maxFrames = TX_BATCH;
                if (bs > 0) maxFrames = Math.Min(maxFrames, bs - inBlock);
                int count = 0;
                while (count < maxFrames && sent < total)
                {
                    Array.Clear(cf, 0, CAN_FRAME);
                    cf[0] = (byte)(0x20 | (seq & 0x0F));
                    int chunk = Math.Min(7, total - sent);
                    Array.Copy(payload, sent, cf, 1, chunk);
                    PutMsg(IntPtr.Add(_txBatchPtr, count * _msgSize), txId, cf, 0, CAN_FRAME);
                    sent += chunk;
                    seq = (seq + 1) & 0x0F;
                    inBlock++;
                    count++;
                }
                uint n = (uint)count;
                w = PassThruWriteMsgs(_chan, _txBatchPtr, ref n, 2000);
                if (w != 0) return w;
                if (sent < total) WaitMicros(500);
            }
            else
            {
                WaitMicros(stUs);
                Array.Clear(cf, 0, CAN_FRAME);
                cf[0] = (byte)(0x20 | (seq & 0x0F));
                int chunk = Math.Min(7, total - sent);
                Array.Copy(payload, sent, cf, 1, chunk);
                w = SendFrame(txId, cf);
                if (w != 0) return w;
                sent += chunk;
                seq = (seq + 1) & 0x0F;
                inBlock++;
            }

            if (bs > 0 && inBlock >= bs && sent < total)
            {
                inBlock = 0;
                waitStart = Environment.TickCount;
                while (true)
                {
                    int rem = 2000 - unchecked(Environment.TickCount - waitStart);
                    if (rem <= 0) return 9;
                    byte[] fc;
                    if (!ReadFrameFor(rxId, rem, out fc)) return 9;
                    if ((fc[0] & 0xF0) != 0x30) continue;
                    byte fs = (byte)(fc[0] & 0x0F);
                    if (fs == 0)
                    {
                        bs = (fc.Length > 1) ? fc[1] : 0;
                        stmin = (fc.Length > 2) ? fc[2] : (byte)0;
                        break;
                    }
                    if (fs == 1) { waitStart = Environment.TickCount; continue; }
                    return 23;
                }
            }
        }
        return 0;
    }

    static int RawRecvIsoTp(uint rxId, uint fcId, int timeoutMs)
    {
        int start = Environment.TickCount;
        while (true)
        {
            int rem = timeoutMs - unchecked(Environment.TickCount - start);
            if (rem <= 0) return 9;

            byte[] first;
            if (!ReadFrameFor(rxId, rem, out first)) return 9;
            int pci = (first[0] >> 4) & 0x0F;

            if (pci == 0x0)
            {
                int len = first[0] & 0x0F;
                if (len == 0 || len > first.Length - 1) continue;
                Say("RX " + rxId.ToString("X") + " " + ToHex(first, 1, len));
                return 0;
            }
            if (pci == 0x1 && first.Length >= 2)
            {
                int len = ((first[0] & 0x0F) << 8) | first[1];
                if (len <= 0 || len > 4095) return 23;
                byte[] buf = new byte[len];
                int have = Math.Min(len, first.Length - 2);
                Array.Copy(first, 2, buf, 0, have);

                byte[] fcOut = new byte[CAN_FRAME];
                fcOut[0] = 0x30; fcOut[1] = 0x00; fcOut[2] = 0x00;
                int fw = SendFrame(fcId, fcOut);
                if (fw != 0) return fw;

                int expect = 1;
                while (have < len)
                {
                    byte[] cf;
                    if (!ReadFrameFor(rxId, 1500, out cf)) return 9;
                    if (((cf[0] >> 4) & 0x0F) != 0x2) continue;
                    if ((cf[0] & 0x0F) != (expect & 0x0F)) return 24;
                    expect = (expect + 1) & 0x0F;
                    int chunk = Math.Min(7, len - have);
                    if (chunk > cf.Length - 1) return 24;
                    Array.Copy(cf, 1, buf, have, chunk);
                    have += chunk;
                }
                Say("RX " + rxId.ToString("X") + " " + ToHex(buf, 0, len));
                return 0;
            }
        }
    }

    static int FlushRx()
    {
        PassThruIoctl(_chan, CLEAR_RX_BUFFER, IntPtr.Zero, IntPtr.Zero);
        int dropped = 0;
        while (true)
        {
            uint n = 1;
            int r = PassThruReadMsgs(_chan, _rxPtr, ref n, 5);
            if (r != 0 || n == 0) break;
            dropped++;
            if (dropped > 2000) break;
        }
        return dropped;
    }

    static int Main(string[] args)
    {
        uint baud = 500000;
        uint respId = 0x7E8;
        bool acceptAll = false;
        string dllPath = null;
        foreach (string a in args)
        {
            if (a.StartsWith("--baud=")) baud = uint.Parse(a.Substring(7), CultureInfo.InvariantCulture);
            else if (a.StartsWith("--rxid="))
            {
                string v = a.Substring(7);
                if (v.Equals("ANY", StringComparison.OrdinalIgnoreCase)) acceptAll = true;
                else respId = uint.Parse(v, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            else if (a.StartsWith("--stmin-floor=")) _stminFloorMs = int.Parse(a.Substring(14), CultureInfo.InvariantCulture);
            else if (a.StartsWith("--dll=")) dllPath = a.Substring(6);
        }

        try
        {
            LoadJ2534(dllPath);
        }
        catch (Exception ex)
        {
            Err(-3, ex.Message);
            return 3;
        }

        int r = OpenChannel(baud, respId, acceptAll);
        if (r != 0) { Err(r, "open/connect"); return 2; }
        SayNow("OK OPEN " + _chan);

        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            line = line.Trim();
            if (line.Length == 0) continue;

            int sp = line.IndexOf(' ');
            string cmd = (sp < 0) ? line : line.Substring(0, sp);
            string rest = (sp < 0) ? "" : line.Substring(sp + 1).Trim();

            if (cmd.Equals("QUIT", StringComparison.OrdinalIgnoreCase)) break;

            if (cmd.Equals("FLUSH", StringComparison.OrdinalIgnoreCase))
            {
                SayNow("OK FLUSH " + FlushRx());
            }
            else if (cmd.Equals("VBATT", StringComparison.OrdinalIgnoreCase))
            {
                IntPtr po = Marshal.AllocHGlobal(4);
                try
                {
                    int vr = PassThruIoctl(_dev, READ_VBATT, IntPtr.Zero, po);
                    if (vr == 0) SayNow("OK VBATT " + Marshal.ReadInt32(po));
                    else Err(vr, "vbatt");
                }
                finally { Marshal.FreeHGlobal(po); }
            }
            else if (cmd.Equals("SEND", StringComparison.OrdinalIgnoreCase))
            {
                string[] parts = rest.Split(new char[] { ' ' }, 3, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 3) { Err(-1, "bad send args"); continue; }
                try
                {
                    uint txId = uint.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    uint rxId = uint.Parse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    byte[] payload = ParseHex(parts[2]);
                    int sr = RawSendIsoTp(txId, rxId, payload);
                    if (sr != 0) Err(sr, "send");
                    else SayNow("OK SEND");
                }
                catch (Exception ex) { Err(-1, ex.Message); }
            }
            else if (cmd.Equals("RECV", StringComparison.OrdinalIgnoreCase))
            {
                string[] parts = rest.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 3) { Err(-1, "bad recv args"); continue; }
                try
                {
                    uint rxId = uint.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    uint fcId = uint.Parse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    int timeoutMs = int.Parse(parts[2], CultureInfo.InvariantCulture);
                    int rr = RawRecvIsoTp(rxId, fcId, timeoutMs);
                    if (rr != 0) Err(rr, "recv");
                    else SayNow("OK RECV");
                }
                catch (Exception ex) { Err(-1, ex.Message); }
            }
            else if (cmd.Equals("RAWTX", StringComparison.OrdinalIgnoreCase))
            {
                string[] parts = rest.Split(new char[] { ' ' }, 2, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) { Err(-1, "bad rawtx args"); continue; }
                try
                {
                    uint txId = uint.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    byte[] frame = ParseHex(parts[1]);
                    if (frame.Length > 8) { Err(-2, "raw frame > 8 bytes"); continue; }
                    int sr = SendFrame(txId, frame);
                    if (sr != 0) Err(sr, "rawtx");
                    else SayNow("OK RAWTX");
                }
                catch (Exception ex) { Err(-1, ex.Message); }
            }
            else if (cmd.Equals("RAWRX", StringComparison.OrdinalIgnoreCase))
            {
                string[] parts = rest.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) { Err(-1, "bad rawrx args"); continue; }
                try
                {
                    bool anyId = parts[0].Equals("ANY", StringComparison.OrdinalIgnoreCase);
                    uint rxId = anyId ? 0u : uint.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    int timeoutMs = int.Parse(parts[1], CultureInfo.InvariantCulture);
                    uint gotId;
                    byte[] data;
                    if (!ReadRawFrame(anyId, rxId, timeoutMs, out gotId, out data))
                        Err(9, "rawrx");
                    else
                    {
                        Say("RX " + gotId.ToString("X") + " " + ToHex(data, 0, data.Length));
                        SayNow("OK RAWRX");
                    }
                }
                catch (Exception ex) { Err(-1, ex.Message); }
            }
            else
            {
                Err(-1, "unknown " + cmd);
            }
        }

        if (_connected)
        {
            PassThruIoctl(_chan, CLEAR_MSG_FILTERS, IntPtr.Zero, IntPtr.Zero);
            PassThruDisconnect(_chan);
        }
        if (_dev != 0) PassThruClose(_dev);
        SayNow("OK BYE");
        return 0;
    }
}
