namespace ObsorRuntime;

public static class StrDec
{
    public static string Decrypt(string s, byte key)
    {
        var bytes = new byte[s.Length];
        for (int i = 0; i < s.Length; i++) bytes[i] = (byte)(s[i] ^ key);
        return System.Text.Encoding.UTF8.GetString(bytes);
    }
}
