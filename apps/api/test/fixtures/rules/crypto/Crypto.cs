// Fixtures for the shared cryptography rules in C# (coverage wave 1).
// Keys here are made-up placeholders; the point is where they come from, not what they are.
using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

public class TokenKeys
{
    private static readonly byte[] SigningKey = Encoding.UTF8.GetBytes("placeholder-signing-key-000000");

    public SymmetricSecurityKey Fixed()
    {
        // ruleid: aise.generic.crypto.hardcoded-key
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes("placeholder-signing-key-000000"));
    }

    public SymmetricSecurityKey FromField()
    {
        // ruleid: aise.generic.crypto.hardcoded-key
        return new SymmetricSecurityKey(SigningKey);
    }

    public SymmetricSecurityKey FromConfiguration(string configuredKey)
    {
        // ok: aise.generic.crypto.hardcoded-key
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes(configuredKey));
    }
}

public class Ciphers
{
    public byte[] Encrypt(byte[] data, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        // ruleid: aise.generic.crypto.static-iv
        aes.IV = new byte[16];
        using var encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] EncryptFixedKey(byte[] data)
    {
        using var aes = Aes.Create();
        // ruleid: aise.generic.crypto.hardcoded-key
        aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
        // ok: aise.generic.crypto.static-iv
        aes.GenerateIV();
        using var encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] Legacy(byte[] data, byte[] key, byte[] iv)
    {
        // ruleid: aise.generic.crypto.weak-cipher
        using var des = TripleDES.Create();
        // ruleid: aise.generic.crypto.weak-cipher
        des.Mode = CipherMode.ECB;
        return des.CreateEncryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] Modern(byte[] data, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        // ok: aise.generic.crypto.weak-cipher
        aes.Mode = CipherMode.CBC;
        return aes.CreateEncryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
    }
}

public class Codes
{
    private readonly Random random = new Random();

    public string ResetCode()
    {
        // ruleid: aise.generic.crypto.weak-random
        var resetCode = random.Next(100000, 999999).ToString();
        return resetCode;
    }

    public string StrongResetCode()
    {
        // ok: aise.generic.crypto.weak-random
        var resetCode = RandomNumberGenerator.GetInt32(100000, 999999).ToString();
        return resetCode;
    }

    public int Dice()
    {
        // ok: aise.generic.crypto.weak-random
        var roll = random.Next(1, 7);
        return roll;
    }
}

public class Rsa
{
    public RSA Weak()
    {
        // ruleid: aise.generic.crypto.short-key
        return new RSACryptoServiceProvider(1024);
    }

    public RSA Strong()
    {
        // ok: aise.generic.crypto.short-key
        return RSA.Create(3072);
    }
}
