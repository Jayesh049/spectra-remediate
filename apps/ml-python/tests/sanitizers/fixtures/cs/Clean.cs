using System;
using System.Net;

namespace App
{
    public static class Clean
    {
        public static string Html(string s) => WebUtility.HtmlEncode(s);

        public static string Leaky(string s)
        {
            if (s.Length > 5)
            {
                return s.Substring(0, 5);
            }
            return s;
        }

        public static int Id(string s)
        {
            if (!int.TryParse(s, out var n))
            {
                throw new ArgumentException("digits only");
            }
            return n;
        }

        public static string FileName(string p) => System.IO.Path.GetFileName(p);
    }
}
