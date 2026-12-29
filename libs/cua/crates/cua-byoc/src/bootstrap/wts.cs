// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

// Locale-free wtsapi32 + process-token probe shared by the Windows first-boot
// UserData script and tscon-recover.ps1. Compiled by `Add-Type -Path` under
// .NET Framework 4.x (C# 5), so: no inline `out` declarations, no expression
// bodies or string interpolation.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class CuaWts {
    [StructLayout(LayoutKind.Sequential)]
    struct Session {
        public int SessionId;
        public IntPtr Station;
        public int State;
    }

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
    static extern bool WTSEnumerateSessionsW(IntPtr h, int r, int v, out IntPtr p, out int n);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
    static extern bool WTSQuerySessionInformationW(IntPtr h, int s, int c, out IntPtr p, out int n);

    [DllImport("wtsapi32.dll")]
    static extern void WTSFreeMemory(IntPtr p);

    [DllImport("kernel32.dll")]
    static extern IntPtr OpenProcess(uint a, bool b, int c);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", EntryPoint = "WTSGetActiveConsoleSessionId")]
    public static extern int Console();

    [DllImport("advapi32.dll")]
    static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);

    [DllImport("advapi32.dll")]
    static extern bool GetTokenInformation(IntPtr t, int c, IntPtr b, int l, out int r);

    // SessionId >= 1 sessions in a numeric WTS_CONNECTSTATE_CLASS
    // (WTSActive = 0, WTSDisconnected = 4): never the localized quser output.
    public static List<int> Ids(int state) {
        var ids = new List<int>();
        IntPtr p;
        int n;
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out p, out n)) return ids;
        try {
            int z = Marshal.SizeOf(typeof(Session));
            for (int i = 0; i < n; i++) {
                var s = Marshal.PtrToStructure<Session>(IntPtr.Add(p, i * z));
                if (s.State == state && s.SessionId > 0) ids.Add(s.SessionId);
            }
        } finally {
            WTSFreeMemory(p);
        }
        return ids;
    }

    // WTSUserName (5) or WTSDomainName (7) for the same session.
    public static string User(int sessionId, int field = 5) {
        IntPtr p;
        int n;
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, field, out p, out n)) return "";
        try {
            return Marshal.PtrToStringUni(p);
        } finally {
            WTSFreeMemory(p);
        }
    }

    // Reads the process token group SIDs straight out of GetTokenInformation
    // and compares the well-known SID, so an orphaned member of the local
    // Administrators group cannot make this throw the way Get-LocalGroupMember
    // does, and the check stays locale-free. The two-call sizing pattern sizes
    // the buffer from the token itself, so a token carrying many group SIDs
    // never fails with ERROR_INSUFFICIENT_BUFFER.
    public static bool HasGroup(int processId, string groupSid, string ownerSid) {
        IntPtr p = OpenProcess(0x1000, false, processId);
        if (p == IntPtr.Zero) return false;
        try {
            IntPtr t;
            if (!OpenProcessToken(p, 8, out t)) return false;
            try {
                // Match the owner and group on the same process token.
                if (!String.IsNullOrEmpty(ownerSid)) {
                    using (var id = new WindowsIdentity(t)) {
                        if (id.User == null || id.User.Value != ownerSid) return false;
                    }
                }
                int len = 0;
                GetTokenInformation(t, 2, IntPtr.Zero, 0, out len);
                if (len <= 0) return false;
                IntPtr b = Marshal.AllocHGlobal(len);
                try {
                    if (!GetTokenInformation(t, 2, b, len, out len)) return false;
                    // TOKEN_GROUPS: DWORD GroupCount, then SID_AND_ATTRIBUTES
                    // (pointer + DWORD) whose stride is IntPtr.Size * 2 on both
                    // x64 (16) and x86 (8), after IntPtr.Size bytes of header.
                    int n = Marshal.ReadInt32(b);
                    int o = IntPtr.Size;
                    for (int i = 0; i < n; i++) {
                        IntPtr s = Marshal.ReadIntPtr(b, o + i * o * 2);
                        if (s != IntPtr.Zero && new SecurityIdentifier(s).Value == groupSid) return true;
                    }
                    return false;
                } finally {
                    Marshal.FreeHGlobal(b);
                }
            } finally {
                CloseHandle(t);
            }
        } finally {
            CloseHandle(p);
        }
    }
}
