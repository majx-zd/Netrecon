using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace NetReconDesk.Services.Tools;

/// <summary>An SNMP v3 user. Auth: "" (none), md5, sha, sha256, sha512. Priv: "" (none), des, aes (128 bit).</summary>
public sealed record SnmpV3User(string User, string Auth, string AuthPassword, string Priv, string PrivPassword)
{
    public string Level => Priv.Length > 0 ? "encrypted" : Auth.Length > 0 ? "signed, not encrypted" : "no password";
    /// <summary>Never print the passwords (records do by default).</summary>
    public override string ToString() => $"SNMP v3 {User}";
}

/// <summary>The USM side of SNMP v3 (RFC 3414, 3826, 7860) for one user on one device: keys, digest, encryption, device clock.</summary>
internal sealed class SnmpV3Session
{
    private readonly SnmpV3User _u;
    private readonly byte[] _authKu, _privKu;
    private byte[] _authKey = Array.Empty<byte>(), _privKey = Array.Empty<byte>();
    private byte[] _engine = Array.Empty<byte>();
    private uint _boots, _time;
    private long _at;
    private ulong _salt = BinaryPrimitives.ReadUInt64BigEndian(RandomNumberGenerator.GetBytes(8));

    public SnmpV3Session(SnmpV3User u)
    {
        _u = u;
        _authKu = PasswordKey(u.AuthPassword, u.Auth.Length > 0);
        _privKu = PasswordKey(u.PrivPassword, u.Priv.Length > 0);
    }

    public bool Known => _engine.Length > 0;
    private int MacLength => _u.Auth switch { "" => 0, "sha256" => 24, "sha512" => 48, _ => 12 };

    /// <summary>Takes the engine ID and clock the device reports.</summary>
    public void Follow(Message m)
    {
        if (!m.Engine.AsSpan().SequenceEqual(_engine))
        {
            _engine = m.Engine;
            _authKey = _u.Auth.Length > 0 ? Hash(_authKu.Concat(_engine).Concat(_authKu).ToArray()) : Array.Empty<byte>();
            _privKey = _u.Priv.Length > 0 ? Hash(_privKu.Concat(_engine).Concat(_privKu).ToArray()) : Array.Empty<byte>();
        }
        (_boots, _time, _at) = (m.Boots, m.Time, Stopwatch.GetTimestamp());
    }

    /// <summary>The first question: carries no username and no secret, the device answers with its engine ID and clock.</summary>
    public static byte[] Discovery(int id) =>
        Wrap(id, 4, Ber.Tlv(0x30, Ber.Tlv(4), Ber.Int(0), Ber.Int(0), Ber.Tlv(4), Ber.Tlv(4), Ber.Tlv(4)),
             Ber.Tlv(0x30, Ber.Tlv(4), Ber.Tlv(4), Ber.Tlv(0xA0, Ber.Int(id), Ber.Int(0), Ber.Int(0), Ber.Tlv(0x30))));

    public byte[] Build(int id, byte[] pdu)
    {
        uint now = _time + (uint)Stopwatch.GetElapsedTime(_at).TotalSeconds;
        var data = Ber.Tlv(0x30, Ber.Tlv(4, _engine), Ber.Tlv(4), pdu);
        var salt = Array.Empty<byte>();
        if (_u.Priv.Length > 0)
        {
            salt = new byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(salt, ++_salt);
            if (_u.Priv == "des") BinaryPrimitives.WriteUInt32BigEndian(salt, _boots);
            data = Ber.Tlv(4, Crypt(data, _boots, now, salt, true));
        }
        int mac = MacLength;
        var tail = Ber.Tlv(4, salt);
        var usm = Ber.Tlv(0x30, Ber.Tlv(4, _engine), Ber.Int(_boots), Ber.Int(now), Ber.Tlv(4, Encoding.UTF8.GetBytes(_u.User)), Ber.Tlv(4, new byte[mac]), tail);
        var msg = Wrap(id, (byte)(4 | (mac > 0 ? 1 : 0) | (_u.Priv.Length > 0 ? 2 : 0)), usm, data);
        // the digest field sits just before the privacy parameters
        if (mac > 0) Hmac(msg).AsSpan(0, mac).CopyTo(msg.AsSpan(msg.Length - data.Length - tail.Length - mac));
        return msg;
    }

    public sealed record Message(int Id, byte[] Engine, uint Boots, uint Time, byte[] Pdu) { public bool Report => Pdu.Length > 0 && Pdu[0] == 0xA8; }

    /// <summary>Checks and decrypts an answer. Null when it is not a valid answer for this user. Broken data throws what <see cref="Ber.Read"/> throws.</summary>
    public Message? Open(byte[] d)
    {
        var msg = Ber.Read(d, 0);
        var version = Ber.Read(d, msg.start);
        if (Ber.Number(d, version.start, version.end) != 3) return null;
        var head = Ber.Read(d, version.end);
        var id = Ber.Read(d, head.start);
        var flagField = Ber.Read(d, Ber.Read(d, id.end).end);
        if (flagField.end == flagField.start) return null;
        byte flags = d[flagField.start];
        var usmField = Ber.Read(d, head.end);
        var usm = Ber.Read(d, usmField.start);
        var engine = Ber.Read(d, usm.start);
        var boots = Ber.Read(d, engine.end);
        var time = Ber.Read(d, boots.end);
        var user = Ber.Read(d, time.end);
        var mac = Ber.Read(d, user.end);
        var salt = Ber.Read(d, mac.end);
        var data = Ber.Read(d, usmField.end);
        var m = new Message((int)Ber.Number(d, id.start, id.end), d[engine.start..engine.end], (uint)Ber.Number(d, boots.start, boots.end), (uint)Ber.Number(d, time.start, time.end), Array.Empty<byte>());

        bool signed = (flags & 1) != 0, encrypted = (flags & 2) != 0;
        if (signed)
        {
            if (_u.Auth.Length == 0 || mac.end - mac.start != MacLength || !m.Engine.AsSpan().SequenceEqual(_engine)) return null;
            var whole = d[..msg.end];
            whole.AsSpan(mac.start, MacLength).Clear();
            if (!CryptographicOperations.FixedTimeEquals(Hmac(whole).AsSpan(0, MacLength), d.AsSpan(mac.start, MacLength))) return null;
        }
        var body = d;
        if (encrypted)
        {
            if (!signed || _u.Priv.Length == 0 || salt.end - salt.start != 8 || data.tag != 4) return null;
            if (_u.Priv == "des" && (data.end - data.start) % 8 != 0) return null;
            body = Crypt(d[data.start..data.end], m.Boots, m.Time, d[salt.start..salt.end], false);
            data = Ber.Read(body, 0);
        }
        if (data.tag != 0x30) return null;
        var context = Ber.Read(body, Ber.Read(body, data.start).end);
        m = m with { Pdu = body[context.end..data.end] };
        // an answer must be protected like the question was; only error reports may come in the clear
        return !m.Report && (_u.Auth.Length > 0 && !signed || _u.Priv.Length > 0 && !encrypted) ? null : m;
    }

    private static byte[] Wrap(int id, byte flags, byte[] usm, byte[] data) =>
        Ber.Tlv(0x30, Ber.Int(3), Ber.Tlv(0x30, Ber.Int(id), Ber.Int(65507), Ber.Tlv(4, new[] { flags }), Ber.Int(3)), Ber.Tlv(4, usm), data);

    private byte[] Hash(byte[] d) => _u.Auth switch { "md5" => MD5.HashData(d), "sha256" => SHA256.HashData(d), "sha512" => SHA512.HashData(d), _ => SHA1.HashData(d) };
    private byte[] Hmac(byte[] d) => _u.Auth switch { "md5" => HMACMD5.HashData(_authKey, d), "sha256" => HMACSHA256.HashData(_authKey, d), "sha512" => HMACSHA512.HashData(_authKey, d), _ => HMACSHA1.HashData(_authKey, d) };

    /// <summary>Hash of the password repeated to 1 MB. Bound to the device in <see cref="Follow"/>.</summary>
    private byte[] PasswordKey(string password, bool used)
    {
        var p = Encoding.UTF8.GetBytes(password);
        if (!used) return Array.Empty<byte>();
        if (p.Length == 0) throw new SnmpException($"A password of the SNMP v3 login {_u.User} is missing. Type it on the Vendor logins page.");
        var mb = new byte[1048576];
        for (int i = 0; i < mb.Length; i += p.Length) p.AsSpan(0, Math.Min(p.Length, mb.Length - i)).CopyTo(mb.AsSpan(i));
        return Hash(mb);
    }

    private byte[] Crypt(byte[] data, uint boots, uint time, byte[] salt, bool encrypt)
    {
        if (_u.Priv == "des")
        {
            using var des = DES.Create();
            des.Key = _privKey[..8];
            var iv = _privKey[8..16].Zip(salt, (a, b) => (byte)(a ^ b)).ToArray();
            if (encrypt) Array.Resize(ref data, (data.Length + 7) / 8 * 8);
            return encrypt ? des.EncryptCbc(data, iv, PaddingMode.None) : des.DecryptCbc(data, iv, PaddingMode.None);
        }
        using var aes = Aes.Create();
        aes.Key = _privKey[..16];
        // CFB with 128-bit feedback, whatever the length: the block cipher only makes the key stream
        var block = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(block, boots);
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(4), time);
        salt.CopyTo(block, 8);
        var result = new byte[data.Length];
        for (int p = 0; p < data.Length; p += 16)
        {
            var stream = aes.EncryptEcb(block, PaddingMode.None);
            int n = Math.Min(16, data.Length - p);
            for (int i = 0; i < n; i++) result[p + i] = (byte)(data[p + i] ^ stream[i]);
            (encrypt ? result : data).AsSpan(p, n).CopyTo(block);
        }
        return result;
    }

    /// <summary>usmStats counters a device answers with when it refuses.</summary>
    public static string ReportText(uint[] oid) => (oid.Length > 9 ? oid[9] : 0) switch
    {
        1 => "it does not allow this security level or protocol for the user",
        3 => "unknown username",
        5 => "wrong auth password or auth protocol",
        6 => "wrong privacy password or privacy protocol",
        _ => "the request was refused",
    };

    /// <summary>Not in time window (2) or unknown engine ID (4): the answer carries the right values.</summary>
    public static bool Correctable(uint[] oid) => oid.Length > 9 && oid[9] is 2 or 4;
}
