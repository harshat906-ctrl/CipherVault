using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace CipherVault
{
    public class UserRecord
    {
        public string Id { get; set; }
        public string Username { get; set; }
        public string FullName { get; set; }
        public string Email { get; set; }
        public string PasswordSaltHex { get; set; }
        public string PasswordHashHex { get; set; }
        public string CreatedAt { get; set; }
    }

    public class EncryptedFileRecord
    {
        public string Id { get; set; }
        public string OwnerUsername { get; set; }
        public string OriginalFileName { get; set; }
        public string StoredFileName { get; set; }
        public string SensitivityLevel { get; set; }
        public long OriginalSizeBytes { get; set; }
        public long EncryptedSizeBytes { get; set; }
        public string OriginalSha256 { get; set; }
        public string EncryptedSha256 { get; set; }
        public string SaltHex { get; set; }
        public string IvHex { get; set; }
        public string CipherPreviewHex { get; set; }
        public string Algorithm { get; set; }
        public int KdfIterations { get; set; }
        public string CreatedAt { get; set; }
        public int DecryptCount { get; set; }
    }

    public class AuditLogRecord
    {
        public string Id { get; set; }
        public string Timestamp { get; set; }
        public string Username { get; set; }
        public string Action { get; set; }
        public string TargetFile { get; set; }
        public string Status { get; set; }
        public string Details { get; set; }
    }

    public class VaultDatabase
    {
        public List<UserRecord> Users { get; set; }
        public List<EncryptedFileRecord> Files { get; set; }
        public List<AuditLogRecord> AuditLogs { get; set; }

        public VaultDatabase()
        {
            Users = new List<UserRecord>();
            Files = new List<EncryptedFileRecord>();
            AuditLogs = new List<AuditLogRecord>();
        }
    }

    public class SessionInfo
    {
        public string Token { get; set; }
        public string Username { get; set; }
        public string FullName { get; set; }
        public DateTime ExpiresAt { get; set; }
    }

    internal class HttpReq
    {
        public string Method { get; set; }
        public string Path { get; set; }
        public Dictionary<string, string> Query { get; set; }
        public Dictionary<string, string> Headers { get; set; }
        public byte[] Body { get; set; }

        public HttpReq()
        {
            Query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Body = new byte[0];
        }
    }

    internal static class CryptoEngine
    {
        public const int KdfIterations = 100000;
        public static readonly byte[] MagicBytes = new byte[] { 0x43, 0x56, 0x4C, 0x54 }; // "CVLT"
        public const byte FormatVersion = 0x01;

        public static byte[] GenerateRandomBytes(int length)
        {
            byte[] buffer = new byte[length];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buffer);
            }
            return buffer;
        }

        public static string ToHex(byte[] data)
        {
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("x2"));
            }
            return sb.ToString();
        }

        public static byte[] FromHex(string hex)
        {
            int len = hex.Length / 2;
            byte[] result = new byte[len];
            for (int i = 0; i < len; i++)
            {
                result[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            }
            return result;
        }

        public static string ComputeSha256Hex(byte[] data)
        {
            using (SHA256Managed sha = new SHA256Managed())
            {
                byte[] hash = sha.ComputeHash(data);
                return ToHex(hash);
            }
        }

        // Standard RFC 2898 PBKDF2-HMAC-SHA256 compatible with .NET 4.x
        public static byte[] Pbkdf2Sha256(byte[] passwordBytes, byte[] salt, int iterations, int outputLength)
        {
            using (HMACSHA256 hmac = new HMACSHA256(passwordBytes))
            {
                int hashLen = 32;
                int blockCount = (int)Math.Ceiling((double)outputLength / hashLen);
                byte[] output = new byte[outputLength];
                int offset = 0;

                for (int block = 1; block <= blockCount; block++)
                {
                    byte[] blockBytes = new byte[salt.Length + 4];
                    Buffer.BlockCopy(salt, 0, blockBytes, 0, salt.Length);
                    blockBytes[salt.Length] = (byte)((block >> 24) & 0xFF);
                    blockBytes[salt.Length + 1] = (byte)((block >> 16) & 0xFF);
                    blockBytes[salt.Length + 2] = (byte)((block >> 8) & 0xFF);
                    blockBytes[salt.Length + 3] = (byte)(block & 0xFF);

                    byte[] u = hmac.ComputeHash(blockBytes);
                    byte[] t = new byte[hashLen];
                    Buffer.BlockCopy(u, 0, t, 0, hashLen);

                    for (int iter = 2; iter <= iterations; iter++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int j = 0; j < hashLen; j++)
                        {
                            t[j] ^= u[j];
                        }
                    }

                    int copyLen = Math.Min(hashLen, outputLength - offset);
                    Buffer.BlockCopy(t, 0, output, offset, copyLen);
                    offset += copyLen;
                }
                return output;
            }
        }

        public static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
            {
                return false;
            }
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= a[i] ^ b[i];
            }
            return diff == 0;
        }

        public static byte[] EncryptFilePackage(string originalFileName, byte[] plainBytes, string passphrase, out byte[] saltOut, out byte[] ivOut)
        {
            byte[] salt = GenerateRandomBytes(16);
            byte[] iv = GenerateRandomBytes(16);
            saltOut = salt;
            ivOut = iv;

            byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
            byte[] derived = Pbkdf2Sha256(passBytes, salt, KdfIterations, 64);
            byte[] aesKey = new byte[32];
            byte[] hmacKey = new byte[32];
            Buffer.BlockCopy(derived, 0, aesKey, 0, 32);
            Buffer.BlockCopy(derived, 32, hmacKey, 0, 32);

            // Inner plaintext: [4-byte BE filename len][UTF-8 filename][raw file bytes]
            byte[] nameBytes = Encoding.UTF8.GetBytes(originalFileName);
            byte[] innerPlain = new byte[4 + nameBytes.Length + plainBytes.Length];
            innerPlain[0] = (byte)((nameBytes.Length >> 24) & 0xFF);
            innerPlain[1] = (byte)((nameBytes.Length >> 16) & 0xFF);
            innerPlain[2] = (byte)((nameBytes.Length >> 8) & 0xFF);
            innerPlain[3] = (byte)(nameBytes.Length & 0xFF);
            Buffer.BlockCopy(nameBytes, 0, innerPlain, 4, nameBytes.Length);
            Buffer.BlockCopy(plainBytes, 0, innerPlain, 4 + nameBytes.Length, plainBytes.Length);

            byte[] ciphertext;
            using (AesCryptoServiceProvider aes = new AesCryptoServiceProvider())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aesKey;
                aes.IV = iv;

                using (MemoryStream ms = new MemoryStream())
                using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(innerPlain, 0, innerPlain.Length);
                    cs.FlushFinalBlock();
                    ciphertext = ms.ToArray();
                }
            }

            // Package: [4 magic][1 version][16 salt][16 iv][ciphertext][32 HMAC-SHA256]
            int bodyLen = 4 + 1 + 16 + 16 + ciphertext.Length;
            byte[] package = new byte[bodyLen + 32];
            Buffer.BlockCopy(MagicBytes, 0, package, 0, 4);
            package[4] = FormatVersion;
            Buffer.BlockCopy(salt, 0, package, 5, 16);
            Buffer.BlockCopy(iv, 0, package, 21, 16);
            Buffer.BlockCopy(ciphertext, 0, package, 37, ciphertext.Length);

            using (HMACSHA256 hmac = new HMACSHA256(hmacKey))
            {
                byte[] tag = hmac.ComputeHash(package, 0, bodyLen);
                Buffer.BlockCopy(tag, 0, package, bodyLen, 32);
            }

            Array.Clear(derived, 0, derived.Length);
            Array.Clear(aesKey, 0, aesKey.Length);
            Array.Clear(hmacKey, 0, hmacKey.Length);
            Array.Clear(passBytes, 0, passBytes.Length);

            return package;
        }

        public static void DecryptFilePackage(byte[] package, string passphrase, out string originalFileName, out byte[] plainBytes)
        {
            if (package == null || package.Length < 4 + 1 + 16 + 16 + 16 + 32)
            {
                throw new InvalidDataException("Invalid encrypted file: file is too small or corrupted.");
            }

            for (int i = 0; i < 4; i++)
            {
                if (package[i] != MagicBytes[i])
                {
                    throw new InvalidDataException("Invalid file signature: not a CipherVault (.cvlt) package.");
                }
            }

            if (package[4] != FormatVersion)
            {
                throw new InvalidDataException("Unsupported CipherVault format version.");
            }

            byte[] salt = new byte[16];
            byte[] iv = new byte[16];
            Buffer.BlockCopy(package, 5, salt, 0, 16);
            Buffer.BlockCopy(package, 21, iv, 0, 16);

            int bodyLen = package.Length - 32;
            int cipherLen = bodyLen - 37;
            byte[] ciphertext = new byte[cipherLen];
            byte[] expectedTag = new byte[32];
            Buffer.BlockCopy(package, 37, ciphertext, 0, cipherLen);
            Buffer.BlockCopy(package, bodyLen, expectedTag, 0, 32);

            byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
            byte[] derived = Pbkdf2Sha256(passBytes, salt, KdfIterations, 64);
            byte[] aesKey = new byte[32];
            byte[] hmacKey = new byte[32];
            Buffer.BlockCopy(derived, 0, aesKey, 0, 32);
            Buffer.BlockCopy(derived, 32, hmacKey, 0, 32);

            byte[] actualTag;
            using (HMACSHA256 hmac = new HMACSHA256(hmacKey))
            {
                actualTag = hmac.ComputeHash(package, 0, bodyLen);
            }

            if (!ConstantTimeEquals(expectedTag, actualTag))
            {
                throw new CryptographicException("Authentication failed: Incorrect passphrase or the encrypted file was tampered with.");
            }

            byte[] innerPlain;
            using (AesCryptoServiceProvider aes = new AesCryptoServiceProvider())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aesKey;
                aes.IV = iv;

                using (MemoryStream ms = new MemoryStream())
                using (CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(ciphertext, 0, ciphertext.Length);
                    cs.FlushFinalBlock();
                    innerPlain = ms.ToArray();
                }
            }

            if (innerPlain.Length < 4)
            {
                throw new InvalidDataException("Decrypted payload is malformed.");
            }

            int nameLen = (innerPlain[0] << 24) | (innerPlain[1] << 16) | (innerPlain[2] << 8) | innerPlain[3];
            if (nameLen < 0 || 4 + nameLen > innerPlain.Length)
            {
                throw new InvalidDataException("Decrypted filename header is malformed.");
            }

            originalFileName = Encoding.UTF8.GetString(innerPlain, 4, nameLen);
            int fileLen = innerPlain.Length - 4 - nameLen;
            plainBytes = new byte[fileLen];
            Buffer.BlockCopy(innerPlain, 4 + nameLen, plainBytes, 0, fileLen);

            Array.Clear(derived, 0, derived.Length);
            Array.Clear(aesKey, 0, aesKey.Length);
            Array.Clear(hmacKey, 0, hmacKey.Length);
            Array.Clear(passBytes, 0, passBytes.Length);
        }
    }

    public class Program
    {
        private static readonly object DbLock = new object();
        private static readonly object SessionLock = new object();
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
        private static readonly Dictionary<string, SessionInfo> Sessions = new Dictionary<string, SessionInfo>();

        private static string BaseDir;
        private static string PublicDir;
        private static string DataDir;
        private static string VaultDir;
        private static string DbPath;

        public static void Main(string[] args)
        {
            Json.MaxJsonLength = 50 * 1024 * 1024;
            int port = 8080;
            if (args != null && args.Length > 0)
            {
                int parsedPort;
                if (int.TryParse(args[0], out parsedPort) && parsedPort > 0 && parsedPort < 65536)
                {
                    port = parsedPort;
                }
            }

            if (args != null && args.Length > 1 && Directory.Exists(args[1]))
            {
                BaseDir = args[1];
            }
            else if (Directory.Exists(Path.Combine(Directory.GetCurrentDirectory(), "public")))
            {
                BaseDir = Directory.GetCurrentDirectory();
            }
            else
            {
                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                if (Directory.Exists(Path.Combine(exeDir, "public")))
                {
                    BaseDir = exeDir;
                }
                else
                {
                    BaseDir = Directory.GetParent(exeDir.TrimEnd(Path.DirectorySeparatorChar)).FullName;
                }
            }

            PublicDir = Path.Combine(BaseDir, "public");
            DataDir = Path.Combine(BaseDir, "data");
            VaultDir = Path.Combine(DataDir, "encrypted_vault");
            DbPath = Path.Combine(DataDir, "vault_db.json");

            Directory.CreateDirectory(DataDir);
            Directory.CreateDirectory(VaultDir);
            EnsureDatabaseExists();

            TcpListener listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();

            Console.WriteLine("CipherVault Server listening on http://127.0.0.1:" + port + "/");
            Console.WriteLine("Data directory: " + DataDir);

            while (true)
            {
                TcpClient client = listener.AcceptTcpClient();
                ThreadPool.QueueUserWorkItem(HandleClient, client);
            }
        }

        private static void EnsureDatabaseExists()
        {
            lock (DbLock)
            {
                if (!File.Exists(DbPath))
                {
                    VaultDatabase db = new VaultDatabase();
                    SaveDatabaseUnsafe(db);
                }
            }
        }

        private static VaultDatabase LoadDatabaseUnsafe()
        {
            if (!File.Exists(DbPath))
            {
                return new VaultDatabase();
            }
            string raw = File.ReadAllText(DbPath, Encoding.UTF8);
            VaultDatabase db = Json.Deserialize<VaultDatabase>(raw);
            if (db == null) db = new VaultDatabase();
            if (db.Users == null) db.Users = new List<UserRecord>();
            if (db.Files == null) db.Files = new List<EncryptedFileRecord>();
            if (db.AuditLogs == null) db.AuditLogs = new List<AuditLogRecord>();
            return db;
        }

        private static void SaveDatabaseUnsafe(VaultDatabase db)
        {
            string serialized = Json.Serialize(db);
            File.WriteAllText(DbPath, serialized, Encoding.UTF8);
        }

        private static void AddAuditLogUnsafe(VaultDatabase db, string username, string action, string targetFile, string status, string details)
        {
            AuditLogRecord log = new AuditLogRecord();
            log.Id = "LOG-" + Guid.NewGuid().ToString("N").Substring(0, 8).ToUpperInvariant();
            log.Timestamp = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            log.Username = username;
            log.Action = action;
            log.TargetFile = targetFile;
            log.Status = status;
            log.Details = details;
            db.AuditLogs.Insert(0, log);
            if (db.AuditLogs.Count > 200)
            {
                db.AuditLogs.RemoveRange(200, db.AuditLogs.Count - 200);
            }
        }

        private static HttpReq ReadHttpRequest(NetworkStream stream)
        {
            byte[] buf = new byte[8192];
            MemoryStream raw = new MemoryStream();
            int headerEnd = -1;

            while (headerEnd == -1)
            {
                int read = stream.Read(buf, 0, buf.Length);
                if (read <= 0)
                {
                    return null;
                }
                raw.Write(buf, 0, read);
                byte[] arr = raw.ToArray();
                headerEnd = FindHeaderEnd(arr);
                if (raw.Length > 65536 && headerEnd == -1)
                {
                    throw new InvalidDataException("HTTP header too large.");
                }
            }

            byte[] initial = raw.ToArray();
            string headerText = Encoding.ASCII.GetString(initial, 0, headerEnd);
            string[] lines = headerText.Split(new string[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length == 0) return null;

            string[] reqLine = lines[0].Split(' ');
            if (reqLine.Length < 2) return null;

            HttpReq req = new HttpReq();
            req.Method = reqLine[0].ToUpperInvariant();
            string target = reqLine[1];
            int qIdx = target.IndexOf('?');
            if (qIdx >= 0)
            {
                req.Path = Uri.UnescapeDataString(target.Substring(0, qIdx));
                string qs = target.Substring(qIdx + 1);
                string[] pairs = qs.Split('&');
                for (int i = 0; i < pairs.Length; i++)
                {
                    if (string.IsNullOrEmpty(pairs[i])) continue;
                    int eq = pairs[i].IndexOf('=');
                    if (eq >= 0)
                    {
                        string k = Uri.UnescapeDataString(pairs[i].Substring(0, eq).Replace('+', ' '));
                        string v = Uri.UnescapeDataString(pairs[i].Substring(eq + 1).Replace('+', ' '));
                        req.Query[k] = v;
                    }
                    else
                    {
                        req.Query[Uri.UnescapeDataString(pairs[i])] = "";
                    }
                }
            }
            else
            {
                req.Path = Uri.UnescapeDataString(target);
            }

            int contentLength = 0;
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon > 0)
                {
                    string name = lines[i].Substring(0, colon).Trim();
                    string val = lines[i].Substring(colon + 1).Trim();
                    req.Headers[name] = val;
                    if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    {
                        int.TryParse(val, out contentLength);
                    }
                }
            }

            if (contentLength > 0)
            {
                int bodyStart = headerEnd + 4;
                int alreadyRead = initial.Length - bodyStart;
                byte[] body = new byte[contentLength];
                if (alreadyRead > 0)
                {
                    int copyCount = Math.Min(alreadyRead, contentLength);
                    Buffer.BlockCopy(initial, bodyStart, body, 0, copyCount);
                }
                int offset = alreadyRead;
                while (offset < contentLength)
                {
                    int read = stream.Read(body, offset, contentLength - offset);
                    if (read <= 0) break;
                    offset += read;
                }
                req.Body = body;
            }

            return req;
        }

        private static int FindHeaderEnd(byte[] data)
        {
            for (int i = 0; i <= data.Length - 4; i++)
            {
                if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10)
                {
                    return i;
                }
            }
            return -1;
        }

        private static void HandleClient(object state)
        {
            TcpClient client = (TcpClient)state;
            try
            {
                client.ReceiveTimeout = 30000;
                client.SendTimeout = 30000;
                using (NetworkStream stream = client.GetStream())
                {
                    HttpReq req = ReadHttpRequest(stream);
                    if (req != null)
                    {
                        RouteRequest(req, stream);
                    }
                }
            }
            catch (Exception ex)
            {
                try
                {
                    using (NetworkStream stream = client.GetStream())
                    {
                        WriteJson(stream, 500, new Dictionary<string, object>
                        {
                            { "error", "Internal server error: " + ex.Message }
                        });
                    }
                }
                catch { }
            }
            finally
            {
                try { client.Close(); } catch { }
            }
        }

        private static void RouteRequest(HttpReq req, NetworkStream stream)
        {
            string path = req.Path;
            string method = req.Method;

            if (path.StartsWith("/api/"))
            {
                if (path == "/api/health" && method == "GET")
                {
                    WriteJson(stream, 200, new Dictionary<string, object>
                    {
                        { "status", "online" },
                        { "service", "CipherVault File Encryption Server" },
                        { "cipher", "AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)" },
                        { "kdf", "PBKDF2-HMAC-SHA256 (100,000 iterations)" },
                        { "timestamp", DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") }
                    });
                    return;
                }

                if (path == "/api/auth/register" && method == "POST")
                {
                    HandleRegister(req, stream);
                    return;
                }

                if (path == "/api/auth/login" && method == "POST")
                {
                    HandleLogin(req, stream);
                    return;
                }

                if (path == "/api/auth/logout" && method == "POST")
                {
                    HandleLogout(req, stream);
                    return;
                }

                if (path == "/api/recommend" && method == "POST")
                {
                    HandleRecommend(req, stream);
                    return;
                }

                SessionInfo session = AuthenticateRequest(req);
                if (session == null)
                {
                    WriteJson(stream, 401, new Dictionary<string, object>
                    {
                        { "error", "Authentication required. Please log in." }
                    });
                    return;
                }

                if (path == "/api/auth/me" && method == "GET")
                {
                    WriteJson(stream, 200, new Dictionary<string, object>
                    {
                        { "username", session.Username },
                        { "fullName", session.FullName }
                    });
                    return;
                }

                if (path == "/api/encrypt" && method == "POST")
                {
                    HandleEncrypt(req, stream, session);
                    return;
                }

                if (path == "/api/decrypt" && method == "POST")
                {
                    HandleDecrypt(req, stream, session);
                    return;
                }

                if (path == "/api/files" && method == "GET")
                {
                    HandleListFiles(stream, session);
                    return;
                }

                if (path == "/api/files" && method == "DELETE")
                {
                    HandleDeleteFile(req, stream, session);
                    return;
                }

                if (path == "/api/files/download" && method == "GET")
                {
                    HandleDownloadFile(req, stream, session);
                    return;
                }

                if (path == "/api/dashboard" && method == "GET")
                {
                    HandleDashboard(stream, session);
                    return;
                }

                if (path == "/api/backend-data" && method == "GET")
                {
                    HandleBackendData(stream, session);
                    return;
                }

                WriteJson(stream, 404, new Dictionary<string, object> { { "error", "API endpoint not found." } });
                return;
            }

            ServeStaticFile(path, stream);
        }

        private static Dictionary<string, object> ReadJsonBody(HttpReq req)
        {
            if (req.Body == null || req.Body.Length == 0)
            {
                return new Dictionary<string, object>();
            }
            string body = Encoding.UTF8.GetString(req.Body);
            if (string.IsNullOrWhiteSpace(body))
            {
                return new Dictionary<string, object>();
            }
            Dictionary<string, object> dict = Json.Deserialize<Dictionary<string, object>>(body);
            return dict ?? new Dictionary<string, object>();
        }

        private static string GetString(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
            {
                return val.ToString();
            }
            return string.Empty;
        }

        private static SessionInfo AuthenticateRequest(HttpReq req)
        {
            string auth;
            req.Headers.TryGetValue("Authorization", out auth);
            string token = string.Empty;
            if (!string.IsNullOrEmpty(auth) && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                token = auth.Substring(7).Trim();
            }
            else if (req.Query.ContainsKey("token"))
            {
                token = req.Query["token"];
            }

            if (string.IsNullOrEmpty(token))
            {
                return null;
            }

            lock (SessionLock)
            {
                SessionInfo info;
                if (Sessions.TryGetValue(token, out info))
                {
                    if (info.ExpiresAt > DateTime.UtcNow)
                    {
                        return info;
                    }
                    Sessions.Remove(token);
                }
            }
            return null;
        }

        private static void HandleRegister(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ReadJsonBody(req);
            string username = GetString(body, "username").Trim().ToLowerInvariant();
            string fullName = GetString(body, "fullName").Trim();
            string email = GetString(body, "email").Trim();
            string password = GetString(body, "password");

            if (username.Length < 3 || password.Length < 6 || string.IsNullOrEmpty(fullName))
            {
                WriteJson(stream, 400, new Dictionary<string, object>
                {
                    { "error", "Provide a full name, username (min 3 chars), and password (min 6 chars)." }
                });
                return;
            }

            byte[] salt = CryptoEngine.GenerateRandomBytes(16);
            byte[] hash = CryptoEngine.Pbkdf2Sha256(Encoding.UTF8.GetBytes(password), salt, CryptoEngine.KdfIterations, 32);

            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                for (int i = 0; i < db.Users.Count; i++)
                {
                    if (db.Users[i].Username == username)
                    {
                        WriteJson(stream, 409, new Dictionary<string, object> { { "error", "Username already exists." } });
                        return;
                    }
                }

                UserRecord user = new UserRecord();
                user.Id = "USR-" + Guid.NewGuid().ToString("N").Substring(0, 8).ToUpperInvariant();
                user.Username = username;
                user.FullName = fullName;
                user.Email = email;
                user.PasswordSaltHex = CryptoEngine.ToHex(salt);
                user.PasswordHashHex = CryptoEngine.ToHex(hash);
                user.CreatedAt = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");

                db.Users.Add(user);
                AddAuditLogUnsafe(db, username, "USER_REGISTER", "Vault Account", "SUCCESS", "Registered new encrypted vault account with PBKDF2-HMAC-SHA256.");
                SaveDatabaseUnsafe(db);
            }

            string token = CreateSession(username, fullName);
            WriteJson(stream, 201, new Dictionary<string, object>
            {
                { "token", token },
                { "username", username },
                { "fullName", fullName }
            });
        }

        private static void HandleLogin(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ReadJsonBody(req);
            string username = GetString(body, "username").Trim().ToLowerInvariant();
            string password = GetString(body, "password");

            UserRecord matched = null;
            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                for (int i = 0; i < db.Users.Count; i++)
                {
                    if (db.Users[i].Username == username)
                    {
                        matched = db.Users[i];
                        break;
                    }
                }

                if (matched == null)
                {
                    AddAuditLogUnsafe(db, string.IsNullOrEmpty(username) ? "unknown" : username, "USER_LOGIN", "Vault Account", "FAILED", "Login rejected: account not found.");
                    SaveDatabaseUnsafe(db);
                    WriteJson(stream, 401, new Dictionary<string, object> { { "error", "Invalid username or password." } });
                    return;
                }

                byte[] salt = CryptoEngine.FromHex(matched.PasswordSaltHex);
                byte[] expectedHash = CryptoEngine.FromHex(matched.PasswordHashHex);
                byte[] actualHash = CryptoEngine.Pbkdf2Sha256(Encoding.UTF8.GetBytes(password), salt, CryptoEngine.KdfIterations, 32);

                if (!CryptoEngine.ConstantTimeEquals(expectedHash, actualHash))
                {
                    AddAuditLogUnsafe(db, username, "USER_LOGIN", "Vault Account", "FAILED", "Login rejected: invalid password.");
                    SaveDatabaseUnsafe(db);
                    WriteJson(stream, 401, new Dictionary<string, object> { { "error", "Invalid username or password." } });
                    return;
                }

                AddAuditLogUnsafe(db, username, "USER_LOGIN", "Vault Account", "SUCCESS", "Authenticated user session started.");
                SaveDatabaseUnsafe(db);
            }

            string token = CreateSession(matched.Username, matched.FullName);
            WriteJson(stream, 200, new Dictionary<string, object>
            {
                { "token", token },
                { "username", matched.Username },
                { "fullName", matched.FullName }
            });
        }

        private static void HandleLogout(HttpReq req, NetworkStream stream)
        {
            string auth;
            req.Headers.TryGetValue("Authorization", out auth);
            if (!string.IsNullOrEmpty(auth) && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                string token = auth.Substring(7).Trim();
                lock (SessionLock)
                {
                    Sessions.Remove(token);
                }
            }
            WriteJson(stream, 200, new Dictionary<string, object> { { "ok", true } });
        }

        private static string CreateSession(string username, string fullName)
        {
            string token = CryptoEngine.ToHex(CryptoEngine.GenerateRandomBytes(24));
            SessionInfo info = new SessionInfo();
            info.Token = token;
            info.Username = username;
            info.FullName = fullName;
            info.ExpiresAt = DateTime.UtcNow.AddHours(12);

            lock (SessionLock)
            {
                Sessions[token] = info;
            }
            return token;
        }

        private static void HandleEncrypt(HttpReq req, NetworkStream stream, SessionInfo session)
        {
            Dictionary<string, object> body = ReadJsonBody(req);
            string fileName = Path.GetFileName(GetString(body, "fileName"));
            string contentBase64 = GetString(body, "contentBase64");
            string passphrase = GetString(body, "passphrase");
            string sensitivity = GetString(body, "sensitivityLevel");
            if (string.IsNullOrEmpty(sensitivity)) sensitivity = "Confidential";

            if (string.IsNullOrEmpty(fileName) || string.IsNullOrEmpty(contentBase64) || passphrase.Length < 6)
            {
                WriteJson(stream, 400, new Dictionary<string, object>
                {
                    { "error", "Provide a file, valid content, and an encryption passphrase of at least 6 characters." }
                });
                return;
            }

            byte[] plainBytes;
            try
            {
                plainBytes = Convert.FromBase64String(contentBase64);
            }
            catch
            {
                WriteJson(stream, 400, new Dictionary<string, object> { { "error", "Invalid base64 file payload." } });
                return;
            }

            byte[] salt;
            byte[] iv;
            byte[] encryptedPackage = CryptoEngine.EncryptFilePackage(fileName, plainBytes, passphrase, out salt, out iv);

            string fileId = "ENC-" + Guid.NewGuid().ToString("N").Substring(0, 8).ToUpperInvariant();
            string storedName = fileId + "_" + SanitizeFileName(fileName) + ".cvlt";
            string fullVaultPath = Path.Combine(VaultDir, storedName);
            File.WriteAllBytes(fullVaultPath, encryptedPackage);

            int previewLen = Math.Min(48, encryptedPackage.Length);
            byte[] previewBytes = new byte[previewLen];
            Buffer.BlockCopy(encryptedPackage, 0, previewBytes, 0, previewLen);

            EncryptedFileRecord record = new EncryptedFileRecord();
            record.Id = fileId;
            record.OwnerUsername = session.Username;
            record.OriginalFileName = fileName;
            record.StoredFileName = storedName;
            record.SensitivityLevel = sensitivity;
            record.OriginalSizeBytes = plainBytes.Length;
            record.EncryptedSizeBytes = encryptedPackage.Length;
            record.OriginalSha256 = CryptoEngine.ComputeSha256Hex(plainBytes);
            record.EncryptedSha256 = CryptoEngine.ComputeSha256Hex(encryptedPackage);
            record.SaltHex = CryptoEngine.ToHex(salt);
            record.IvHex = CryptoEngine.ToHex(iv);
            record.CipherPreviewHex = CryptoEngine.ToHex(previewBytes);
            record.Algorithm = "AES-256-CBC + HMAC-SHA256";
            record.KdfIterations = CryptoEngine.KdfIterations;
            record.CreatedAt = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            record.DecryptCount = 0;

            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                db.Files.Insert(0, record);
                AddAuditLogUnsafe(
                    db,
                    session.Username,
                    "FILE_ENCRYPT",
                    fileName,
                    "SUCCESS",
                    string.Format("Encrypted {0} bytes to {1} ({2} bytes) using AES-256-CBC + HMAC-SHA256.", plainBytes.Length, storedName, encryptedPackage.Length)
                );
                SaveDatabaseUnsafe(db);
            }

            WriteJson(stream, 200, new Dictionary<string, object>
            {
                { "file", record },
                { "encryptedBase64", Convert.ToBase64String(encryptedPackage) }
            });
        }

        private static void HandleDecrypt(HttpReq req, NetworkStream stream, SessionInfo session)
        {
            Dictionary<string, object> body = ReadJsonBody(req);
            string fileId = GetString(body, "fileId");
            string contentBase64 = GetString(body, "contentBase64");
            string passphrase = GetString(body, "passphrase");
            string targetLabel = string.IsNullOrEmpty(fileId) ? GetString(body, "fileName") : fileId;

            if (string.IsNullOrEmpty(passphrase))
            {
                WriteJson(stream, 400, new Dictionary<string, object> { { "error", "Passphrase is required for decryption." } });
                return;
            }

            byte[] encryptedPackage = null;
            EncryptedFileRecord matchedRecord = null;

            if (!string.IsNullOrEmpty(fileId))
            {
                lock (DbLock)
                {
                    VaultDatabase db = LoadDatabaseUnsafe();
                    for (int i = 0; i < db.Files.Count; i++)
                    {
                        if (db.Files[i].Id == fileId && db.Files[i].OwnerUsername == session.Username)
                        {
                            matchedRecord = db.Files[i];
                            break;
                        }
                    }
                }

                if (matchedRecord == null)
                {
                    WriteJson(stream, 404, new Dictionary<string, object> { { "error", "Encrypted file record not found in your vault." } });
                    return;
                }

                string path = Path.Combine(VaultDir, matchedRecord.StoredFileName);
                if (!File.Exists(path))
                {
                    WriteJson(stream, 404, new Dictionary<string, object> { { "error", "Encrypted vault file missing from storage." } });
                    return;
                }
                encryptedPackage = File.ReadAllBytes(path);
                targetLabel = matchedRecord.OriginalFileName;
            }
            else if (!string.IsNullOrEmpty(contentBase64))
            {
                try
                {
                    encryptedPackage = Convert.FromBase64String(contentBase64);
                }
                catch
                {
                    WriteJson(stream, 400, new Dictionary<string, object> { { "error", "Invalid base64 encrypted file payload." } });
                    return;
                }
            }
            else
            {
                WriteJson(stream, 400, new Dictionary<string, object> { { "error", "Select a vault file or upload a .cvlt file to decrypt." } });
                return;
            }

            try
            {
                string originalName;
                byte[] plainBytes;
                CryptoEngine.DecryptFilePackage(encryptedPackage, passphrase, out originalName, out plainBytes);
                string decryptedSha = CryptoEngine.ComputeSha256Hex(plainBytes);

                lock (DbLock)
                {
                    VaultDatabase db = LoadDatabaseUnsafe();
                    if (matchedRecord != null)
                    {
                        for (int i = 0; i < db.Files.Count; i++)
                        {
                            if (db.Files[i].Id == matchedRecord.Id)
                            {
                                db.Files[i].DecryptCount += 1;
                                break;
                            }
                        }
                    }
                    AddAuditLogUnsafe(
                        db,
                        session.Username,
                        "FILE_DECRYPT",
                        originalName,
                        "SUCCESS",
                        string.Format("HMAC-SHA256 verified and decrypted {0} ({1} bytes, SHA-256: {2}...).", originalName, plainBytes.Length, decryptedSha.Substring(0, 12))
                    );
                    SaveDatabaseUnsafe(db);
                }

                WriteJson(stream, 200, new Dictionary<string, object>
                {
                    { "originalFileName", originalName },
                    { "sizeBytes", plainBytes.Length },
                    { "sha256", decryptedSha },
                    { "contentBase64", Convert.ToBase64String(plainBytes) }
                });
            }
            catch (Exception ex)
            {
                lock (DbLock)
                {
                    VaultDatabase db = LoadDatabaseUnsafe();
                    AddAuditLogUnsafe(
                        db,
                        session.Username,
                        "FILE_DECRYPT",
                        string.IsNullOrEmpty(targetLabel) ? "Uploaded .cvlt" : targetLabel,
                        "BLOCKED",
                        ex.Message
                    );
                    SaveDatabaseUnsafe(db);
                }

                WriteJson(stream, 400, new Dictionary<string, object> { { "error", ex.Message } });
            }
        }

        private static void HandleListFiles(NetworkStream stream, SessionInfo session)
        {
            List<EncryptedFileRecord> userFiles = new List<EncryptedFileRecord>();
            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                for (int i = 0; i < db.Files.Count; i++)
                {
                    if (db.Files[i].OwnerUsername == session.Username)
                    {
                        userFiles.Add(db.Files[i]);
                    }
                }
            }
            WriteJson(stream, 200, new Dictionary<string, object> { { "files", userFiles } });
        }

        private static void HandleDeleteFile(HttpReq req, NetworkStream stream, SessionInfo session)
        {
            string fileId;
            req.Query.TryGetValue("id", out fileId);
            if (string.IsNullOrEmpty(fileId))
            {
                WriteJson(stream, 400, new Dictionary<string, object> { { "error", "Missing file id." } });
                return;
            }

            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                EncryptedFileRecord target = null;
                int index = -1;
                for (int i = 0; i < db.Files.Count; i++)
                {
                    if (db.Files[i].Id == fileId && db.Files[i].OwnerUsername == session.Username)
                    {
                        target = db.Files[i];
                        index = i;
                        break;
                    }
                }

                if (target == null)
                {
                    WriteJson(stream, 404, new Dictionary<string, object> { { "error", "File not found." } });
                    return;
                }

                string path = Path.Combine(VaultDir, target.StoredFileName);
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
                db.Files.RemoveAt(index);
                AddAuditLogUnsafe(db, session.Username, "FILE_DELETE", target.OriginalFileName, "SUCCESS", "Removed encrypted file " + target.StoredFileName + " from vault.");
                SaveDatabaseUnsafe(db);
            }

            WriteJson(stream, 200, new Dictionary<string, object> { { "deleted", true } });
        }

        private static void HandleDownloadFile(HttpReq req, NetworkStream stream, SessionInfo session)
        {
            string fileId;
            req.Query.TryGetValue("id", out fileId);
            EncryptedFileRecord target = null;
            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                for (int i = 0; i < db.Files.Count; i++)
                {
                    if (db.Files[i].Id == fileId && db.Files[i].OwnerUsername == session.Username)
                    {
                        target = db.Files[i];
                        break;
                    }
                }
            }

            if (target == null)
            {
                WriteJson(stream, 404, new Dictionary<string, object> { { "error", "File not found." } });
                return;
            }

            string path = Path.Combine(VaultDir, target.StoredFileName);
            if (!File.Exists(path))
            {
                WriteJson(stream, 404, new Dictionary<string, object> { { "error", "Encrypted file missing on disk." } });
                return;
            }

            byte[] bytes = File.ReadAllBytes(path);
            WriteResponse(stream, 200, "application/octet-stream", bytes, "attachment; filename=\"" + target.StoredFileName + "\"");
        }

        private static void HandleDashboard(NetworkStream stream, SessionInfo session)
        {
            long totalPlainBytes = 0;
            long totalEncBytes = 0;
            int fileCount = 0;
            int encryptOps = 0;
            int decryptOps = 0;
            int blockedOps = 0;
            Dictionary<string, int> sensitivityCounts = new Dictionary<string, int>();
            List<AuditLogRecord> userLogs = new List<AuditLogRecord>();

            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                for (int i = 0; i < db.Files.Count; i++)
                {
                    EncryptedFileRecord f = db.Files[i];
                    if (f.OwnerUsername == session.Username)
                    {
                        fileCount++;
                        totalPlainBytes += f.OriginalSizeBytes;
                        totalEncBytes += f.EncryptedSizeBytes;
                        if (!sensitivityCounts.ContainsKey(f.SensitivityLevel))
                        {
                            sensitivityCounts[f.SensitivityLevel] = 0;
                        }
                        sensitivityCounts[f.SensitivityLevel]++;
                    }
                }

                for (int i = 0; i < db.AuditLogs.Count; i++)
                {
                    AuditLogRecord log = db.AuditLogs[i];
                    if (log.Username == session.Username)
                    {
                        if (userLogs.Count < 25)
                        {
                            userLogs.Add(log);
                        }
                        if (log.Action == "FILE_ENCRYPT" && log.Status == "SUCCESS") encryptOps++;
                        if (log.Action == "FILE_DECRYPT" && log.Status == "SUCCESS") decryptOps++;
                        if (log.Status == "BLOCKED" || log.Status == "FAILED") blockedOps++;
                    }
                }
            }

            WriteJson(stream, 200, new Dictionary<string, object>
            {
                { "fileCount", fileCount },
                { "totalPlainBytes", totalPlainBytes },
                { "totalEncryptedBytes", totalEncBytes },
                { "encryptOperations", encryptOps },
                { "decryptOperations", decryptOps },
                { "blockedAttempts", blockedOps },
                { "sensitivityBreakdown", sensitivityCounts },
                { "recentLogs", userLogs }
            });
        }

        private static void HandleBackendData(NetworkStream stream, SessionInfo session)
        {
            List<Dictionary<string, object>> sanitizedUsers = new List<Dictionary<string, object>>();
            List<EncryptedFileRecord> files = new List<EncryptedFileRecord>();
            List<AuditLogRecord> logs = new List<AuditLogRecord>();

            lock (DbLock)
            {
                VaultDatabase db = LoadDatabaseUnsafe();
                for (int i = 0; i < db.Users.Count; i++)
                {
                    UserRecord u = db.Users[i];
                    sanitizedUsers.Add(new Dictionary<string, object>
                    {
                        { "id", u.Id },
                        { "username", u.Username },
                        { "fullName", u.FullName },
                        { "passwordSaltPreview", u.PasswordSaltHex.Substring(0, Math.Min(16, u.PasswordSaltHex.Length)) + "..." },
                        { "passwordHashPreview", u.PasswordHashHex.Substring(0, Math.Min(20, u.PasswordHashHex.Length)) + "... (PBKDF2-SHA256)" },
                        { "createdAt", u.CreatedAt }
                    });
                }

                for (int i = 0; i < db.Files.Count; i++)
                {
                    if (db.Files[i].OwnerUsername == session.Username)
                    {
                        files.Add(db.Files[i]);
                    }
                }

                int maxLogs = Math.Min(20, db.AuditLogs.Count);
                for (int i = 0; i < maxLogs; i++)
                {
                    if (db.AuditLogs[i].Username == session.Username)
                    {
                        logs.Add(db.AuditLogs[i]);
                    }
                }
            }

            List<Dictionary<string, object>> diskFiles = new List<Dictionary<string, object>>();
            for (int i = 0; i < files.Count; i++)
            {
                string fullPath = Path.Combine(VaultDir, files[i].StoredFileName);
                bool exists = File.Exists(fullPath);
                string hexHead = "";
                if (exists)
                {
                    byte[] raw = File.ReadAllBytes(fullPath);
                    int take = Math.Min(64, raw.Length);
                    byte[] slice = new byte[take];
                    Buffer.BlockCopy(raw, 0, slice, 0, take);
                    hexHead = CryptoEngine.ToHex(slice);
                }
                diskFiles.Add(new Dictionary<string, object>
                {
                    { "fileId", files[i].Id },
                    { "storedFileName", files[i].StoredFileName },
                    { "diskPath", "data/encrypted_vault/" + files[i].StoredFileName },
                    { "existsOnDisk", exists },
                    { "sizeBytes", files[i].EncryptedSizeBytes },
                    { "hexHeaderAndCiphertext", hexHead }
                });
            }

            WriteJson(stream, 200, new Dictionary<string, object>
            {
                { "databasePath", "data/vault_db.json" },
                { "vaultDirectory", "data/encrypted_vault/" },
                { "users", sanitizedUsers },
                { "encryptedFileRecords", files },
                { "diskStorageInspection", diskFiles },
                { "auditLogs", logs }
            });
        }

        private static void HandleRecommend(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ReadJsonBody(req);
            string passphrase = GetString(body, "passphrase");
            string sensitivity = GetString(body, "sensitivityLevel");
            if (string.IsNullOrEmpty(sensitivity)) sensitivity = "Confidential";

            bool hasLower = false, hasUpper = false, hasDigit = false, hasSymbol = false;
            for (int i = 0; i < passphrase.Length; i++)
            {
                char c = passphrase[i];
                if (char.IsLower(c)) hasLower = true;
                else if (char.IsUpper(c)) hasUpper = true;
                else if (char.IsDigit(c)) hasDigit = true;
                else hasSymbol = true;
            }

            int charset = 0;
            if (hasLower) charset += 26;
            if (hasUpper) charset += 26;
            if (hasDigit) charset += 10;
            if (hasSymbol) charset += 32;
            if (charset == 0) charset = 1;

            double entropyBits = passphrase.Length * (Math.Log(charset) / Math.Log(2));
            string lowerPass = passphrase.ToLowerInvariant();
            bool hasCommonPattern = lowerPass.Contains("password") || lowerPass.Contains("1234") || lowerPass.Contains("admin") || lowerPass.Contains("qwerty");
            if (hasCommonPattern)
            {
                entropyBits = Math.Max(8.0, entropyBits * 0.45);
            }

            int score = 0;
            if (passphrase.Length >= 8) score += 20;
            if (passphrase.Length >= 12) score += 20;
            if (passphrase.Length >= 16) score += 15;
            if (hasLower && hasUpper) score += 15;
            if (hasDigit) score += 15;
            if (hasSymbol) score += 15;
            if (hasCommonPattern) score = Math.Max(10, score - 40);
            score = Math.Min(100, score);

            string rating = "Weak";
            if (score >= 85) rating = "Very Strong";
            else if (score >= 65) rating = "Strong";
            else if (score >= 40) rating = "Moderate";

            List<string> recommendations = new List<string>();
            if (passphrase.Length < 14) recommendations.Add("Use at least 14-16 characters (e.g., 4 unrelated random words) for file encryption keys.");
            if (!hasUpper || !hasLower) recommendations.Add("Mix uppercase and lowercase characters to expand the key search space.");
            if (!hasDigit) recommendations.Add("Include numbers to prevent pure dictionary attacks.");
            if (!hasSymbol) recommendations.Add("Add special characters (!@#$%^&*) to increase symbol entropy.");
            if (hasCommonPattern) recommendations.Add("Avoid common dictionary words or sequences such as 'password', 'admin', or '1234'.");

            if (sensitivity == "Restricted" || sensitivity == "Confidential")
            {
                recommendations.Add("For " + sensitivity + " files: store the decryption passphrase in a separate password manager, never alongside the .cvlt file.");
                recommendations.Add("Verify SHA-256 checksums before archiving encrypted .cvlt backups to cloud or USB storage.");
            }
            else
            {
                recommendations.Add("Rotate passphrases quarterly and shred/delete plaintext originals after verifying decryption.");
            }

            WriteJson(stream, 200, new Dictionary<string, object>
            {
                { "score", score },
                { "rating", rating },
                { "entropyBits", Math.Round(entropyBits, 1) },
                { "recommendedAlgorithm", "AES-256-CBC + HMAC-SHA256 (PBKDF2 100,000 rounds)" },
                { "recommendations", recommendations }
            });
        }

        private static string SanitizeFileName(string name)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                if (char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_')
                {
                    sb.Append(c);
                }
                else
                {
                    sb.Append('_');
                }
            }
            string cleaned = sb.ToString();
            return cleaned.Length > 40 ? cleaned.Substring(0, 40) : cleaned;
        }

        private static void ServeStaticFile(string urlPath, NetworkStream stream)
        {
            string rel = urlPath == "/" ? "index.html" : urlPath.TrimStart('/');
            rel = rel.Replace('/', Path.DirectorySeparatorChar);
            string fullPath = Path.GetFullPath(Path.Combine(PublicDir, rel));

            if (!fullPath.StartsWith(Path.GetFullPath(PublicDir), StringComparison.OrdinalIgnoreCase) || !File.Exists(fullPath))
            {
                WriteResponse(stream, 404, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("404 Not Found"), null);
                return;
            }

            string ext = Path.GetExtension(fullPath).ToLowerInvariant();
            string contentType = "application/octet-stream";
            if (ext == ".html") contentType = "text/html; charset=utf-8";
            else if (ext == ".css") contentType = "text/css; charset=utf-8";
            else if (ext == ".js") contentType = "application/javascript; charset=utf-8";
            else if (ext == ".json") contentType = "application/json; charset=utf-8";
            else if (ext == ".svg") contentType = "image/svg+xml";
            else if (ext == ".png") contentType = "image/png";

            byte[] data = File.ReadAllBytes(fullPath);
            WriteResponse(stream, 200, contentType, data, null);
        }

        private static void WriteJson(NetworkStream stream, int statusCode, object payload)
        {
            string json = Json.Serialize(payload);
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            WriteResponse(stream, statusCode, "application/json; charset=utf-8", bytes, null);
        }

        private static void WriteResponse(NetworkStream stream, int statusCode, string contentType, byte[] body, string contentDisposition)
        {
            string reason = "OK";
            if (statusCode == 201) reason = "Created";
            else if (statusCode == 400) reason = "Bad Request";
            else if (statusCode == 401) reason = "Unauthorized";
            else if (statusCode == 404) reason = "Not Found";
            else if (statusCode == 409) reason = "Conflict";
            else if (statusCode == 500) reason = "Internal Server Error";

            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("HTTP/1.1 {0} {1}\r\n", statusCode, reason);
            sb.AppendFormat("Content-Type: {0}\r\n", contentType);
            sb.AppendFormat("Content-Length: {0}\r\n", body.Length);
            if (!string.IsNullOrEmpty(contentDisposition))
            {
                sb.AppendFormat("Content-Disposition: {0}\r\n", contentDisposition);
            }
            sb.Append("Connection: close\r\n\r\n");

            byte[] headerBytes = Encoding.ASCII.GetBytes(sb.ToString());
            stream.Write(headerBytes, 0, headerBytes.Length);
            if (body.Length > 0)
            {
                stream.Write(body, 0, body.Length);
            }
            stream.Flush();
        }
    }
}
