using System.Security.Cryptography;
using System.Text;

const int SaltSize = 16;
const int IvSize = 16;
const int MacSize = 32;
const int Pbkdf2Iterations = 200_000;
var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);

var showPassword = args.Contains("--show-password", StringComparer.OrdinalIgnoreCase);
var positionalArgs = args.Where(arg => !arg.Equals("--show-password", StringComparison.OrdinalIgnoreCase)).ToArray();
var useProvidedArguments = positionalArgs.Length > 0;

while (true)
{
    try
    {
        var command = (useProvidedArguments ? positionalArgs[0] : Ask("Komut (encrypt/decrypt/exit)")).Trim().ToLowerInvariant();
        if (command == "exit") break;
        if (command is not ("encrypt" or "decrypt")) throw new ArgumentException("Komut encrypt, decrypt veya exit olmalıdır.");

        var source = ExpandPath(useProvidedArguments ? positionalArgs.ElementAtOrDefault(1) ?? desktop : Ask($"Kaynak yol [{desktop}]", desktop));
        var destinationInput = useProvidedArguments
            ? positionalArgs.ElementAtOrDefault(2)
            : Ask("Hedef yol [decrypt için boş bırak = otomatik]", null);
        var destination = command == "decrypt" && string.IsNullOrWhiteSpace(destinationInput)
            ? DefaultDecryptDestination(source, desktop)
            : ExpandPath(string.IsNullOrWhiteSpace(destinationInput) ? desktop : destinationInput);
        var password = ReadPassword("Şifre: ", showPassword);
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Şifre boş olamaz.");
        if (command == "encrypt")
        {
            var confirmation = ReadPassword("Şifre tekrar: ", showPassword);
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(confirmation)))
                throw new ArgumentException("Şifreler eşleşmiyor; işlem yapılmadı.");
        }

        if (command == "encrypt") Encrypt(source, destination, password);
        else Decrypt(source, destination, password);
    }
    catch (InvalidPasswordException)
    {
        Console.WriteLine("Şifre hatalı veya dosya bozuk. 5 saniye bekleniyor...");
        Thread.Sleep(TimeSpan.FromSeconds(5));
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Hata: {ex.Message}");
    }
    finally
    {
        useProvidedArguments = false;
    }
}

static void Encrypt(string source, string destination, string password)
{
    if (!File.Exists(source) && !Directory.Exists(source)) throw new FileNotFoundException("Kaynak dosya veya klasör bulunamadı.", source);
    using var progress = new ProgressReporter(TotalBytes(source, "*"));
    if (File.Exists(source))
    {
        Directory.CreateDirectory(destination);
        EncryptFile(source, Path.Combine(destination, Path.GetFileName(source) + ".vault"), password, progress);
        progress.Complete();
        Console.WriteLine("Dosya şifrelendi.");
        return;
    }

    var root = Path.Combine(destination, SourceName(source));
    if (Directory.Exists(root) || File.Exists(root)) throw new IOException($"Hedefte aynı isimli bir klasör zaten var: {root}");
    Directory.CreateDirectory(root);
    var nameSalt = RandomNumberGenerator.GetBytes(SaltSize);
    var nameKey = DeriveKey(password, nameSalt);
    WriteMetadata(root, nameSalt, nameKey);

    EncryptDirectory(source, root, password, nameKey, progress);
    progress.Complete();
    Console.WriteLine($"Klasör şifrelendi: {root}");
}

static void EncryptDirectory(string sourceDir, string targetDir, string password, byte[] nameKey, ProgressReporter progress)
{
    foreach (var directory in Directory.EnumerateDirectories(sourceDir))
    {
        var encryptedName = EncryptName(Path.GetFileName(directory), nameKey);
        var newTarget = Path.Combine(targetDir, encryptedName);
        Directory.CreateDirectory(newTarget);
        EncryptDirectory(directory, newTarget, password, nameKey, progress);
    }
    foreach (var file in Directory.EnumerateFiles(sourceDir))
        EncryptFile(file, Path.Combine(targetDir, EncryptName(Path.GetFileName(file), nameKey) + ".vault"), password, progress);
}

static void EncryptFile(string input, string output, string password, ProgressReporter progress)
{
    var salt = RandomNumberGenerator.GetBytes(SaltSize);
    var key = DeriveKey(password, salt);
    var iv = RandomNumberGenerator.GetBytes(IvSize);
    var originalName = Path.GetFileName(input);
    var protectedName = ProtectName(originalName, key);
    Directory.CreateDirectory(Path.GetDirectoryName(output)!);

    using (var target = new FileStream(output, FileMode.CreateNew, FileAccess.Write))
    {
        target.Write("FVLT01"u8);
        target.Write(salt);
        target.Write(iv);
        target.Write(BitConverter.GetBytes(protectedName.Length));
        target.Write(protectedName);
        using var aes = Aes.Create();
        aes.KeySize = 256; aes.Key = key; aes.IV = iv; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
        using var crypto = new CryptoStream(target, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true);
        using var source = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read);
        CopyWithProgress(source, crypto, progress);
        crypto.FlushFinalBlock();
    }
    byte[] tag;
    using (var hmac = new HMACSHA256(key))
    using (var encrypted = new FileStream(output, FileMode.Open, FileAccess.Read, FileShare.Read))
        tag = hmac.ComputeHash(encrypted);
    using var append = new FileStream(output, FileMode.Append, FileAccess.Write);
    append.Write(tag);
    CryptographicOperations.ZeroMemory(key);
}

static void Decrypt(string source, string destination, string password)
{
    if (!File.Exists(source) && !Directory.Exists(source)) throw new FileNotFoundException("Kaynak dosya veya klasör bulunamadı.", source);
    if (Directory.Exists(source))
    {
        var metaPath = Path.Combine(source, ".filevault.meta");
        if (!File.Exists(metaPath))
        {
            var candidateDirs = Directory.GetDirectories(source)
                .Where(d => File.Exists(Path.Combine(d, ".filevault.meta")))
                .ToList();
            if (candidateDirs.Count == 1)
            {
                source = candidateDirs[0];
                Console.WriteLine($"[INFO] Otomatik olarak şifrelenmiş alt klasör seçildi: {Path.GetFileName(source)}");
            }
        }
    }
    using var progress = new ProgressReporter(File.Exists(source) ? new FileInfo(source).Length : TotalBytes(source, "*.vault"));
    if (File.Exists(source))
    {
        Directory.CreateDirectory(destination);
        DecryptFile(source, destination, password, progress);
        progress.Complete();
        Console.WriteLine("Dosya çözüldü.");
        return;
    }
    var (salt, check) = ReadMetadata(source);
    var nameKey = DeriveKey(password, salt);
    if (!CryptographicOperations.FixedTimeEquals(check, HMACSHA256.HashData(nameKey, "FileVault metadata"u8))) throw new InvalidPasswordException();
    DecryptDirectory(source, destination, password, nameKey, progress);
    CryptographicOperations.ZeroMemory(nameKey);
    progress.Complete();
    Console.WriteLine("Klasör çözüldü.");
}

static void DecryptDirectory(string sourceDir, string targetDir, string password, byte[] nameKey, ProgressReporter progress)
{
    Directory.CreateDirectory(targetDir);
    foreach (var directory in Directory.EnumerateDirectories(sourceDir))
    {
        var name = DecryptName(Path.GetFileName(directory), nameKey);
        if (!IsSafeName(name)) throw new InvalidPasswordException();
        DecryptDirectory(directory, Path.Combine(targetDir, name), password, nameKey, progress);
    }
    foreach (var file in Directory.EnumerateFiles(sourceDir, "*.vault")) DecryptFile(file, targetDir, password, progress);
}

static void DecryptFile(string input, string destinationDirectory, string password, ProgressReporter progress)
{
    using var stream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read);
    if (!ReadBytes(stream, 6).SequenceEqual("FVLT01"u8.ToArray())) throw new InvalidPasswordException();
    var salt = ReadBytes(stream, SaltSize); var key = DeriveKey(password, salt);
    var iv = ReadBytes(stream, IvSize);
    var nameLength = BitConverter.ToInt32(ReadBytes(stream, 4));
    if (nameLength < 28 || nameLength > 32_768) throw new InvalidPasswordException();
    var protectedName = ReadBytes(stream, nameLength);
    var cipherStart = stream.Position;
    if (stream.Length - cipherStart <= MacSize) throw new InvalidPasswordException();
    stream.Position = stream.Length - MacSize;
    var suppliedMac = ReadBytes(stream, MacSize);
    stream.Position = 0;
    using var hmac = new HMACSHA256(key);
    var remaining = stream.Length - MacSize;
    var buffer = new byte[81920];
    while (remaining > 0) { var read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining)); if (read == 0) throw new InvalidPasswordException(); hmac.TransformBlock(buffer, 0, read, null, 0); remaining -= read; }
    hmac.TransformFinalBlock([], 0, 0);
    if (!CryptographicOperations.FixedTimeEquals(suppliedMac, hmac.Hash!)) throw new InvalidPasswordException();
    var originalName = UnprotectName(protectedName, key);
    if (!IsSafeName(originalName)) throw new InvalidPasswordException();
    var finalPath = UniquePath(Path.Combine(destinationDirectory, originalName));
    var temporary = finalPath + ".partial";
    stream.Position = cipherStart;
    try
    {
        using var aes = Aes.Create(); aes.KeySize = 256; aes.Key = key; aes.IV = iv; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
        using var limitedCiphertext = new LimitedReadStream(stream, stream.Length - cipherStart - MacSize, progress.Report);
        using var crypto = new CryptoStream(limitedCiphertext, aes.CreateDecryptor(), CryptoStreamMode.Read, leaveOpen: true);
        using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
            crypto.CopyTo(output);
        File.Move(temporary, finalPath);
    }
    catch (CryptographicException) { if (File.Exists(temporary)) File.Delete(temporary); throw new InvalidPasswordException(); }
    finally { CryptographicOperations.ZeroMemory(key); }
}

static byte[] DeriveKey(string password, byte[] salt) => Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
static string EncryptName(string name, byte[] key) => Convert.ToHexString(ProtectName(name, key)).ToLowerInvariant();
static string DecryptName(string name, byte[] key) => UnprotectName(Convert.FromHexString(name), key);
static byte[] ProtectName(string name, byte[] key)
{
    var nonce = RandomNumberGenerator.GetBytes(12); var plain = Encoding.UTF8.GetBytes(name); var cipher = new byte[plain.Length]; var tag = new byte[16];
    using var aes = new AesGcm(key, 16); aes.Encrypt(nonce, plain, cipher, tag);
    return [.. nonce, .. cipher, .. tag];
}
static string UnprotectName(byte[] value, byte[] key)
{
    if (value.Length < 28) throw new InvalidPasswordException();
    var plain = new byte[value.Length - 28];
    try { using var aes = new AesGcm(key, 16); aes.Decrypt(value[..12], value[12..^16], value[^16..], plain); return Encoding.UTF8.GetString(plain); }
    catch (CryptographicException) { throw new InvalidPasswordException(); }
}
static void WriteMetadata(string root, byte[] salt, byte[] key)
{
    using var file = new FileStream(Path.Combine(root, ".filevault.meta"), FileMode.CreateNew, FileAccess.Write);
    file.Write("FVMETA1"u8); file.Write(salt); file.Write(HMACSHA256.HashData(key, "FileVault metadata"u8));
}
static (byte[] Salt, byte[] Check) ReadMetadata(string root)
{
    var path = Path.Combine(root, ".filevault.meta");
    if (!File.Exists(path)) throw new FileNotFoundException("Şifreli klasörün metadata dosyası (.filevault.meta) bulunamadı. Şifreleme işleminin yapıldığı klasörü doğru seçtiğinizden emin olun.", path);
    using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    if (!ReadBytes(file, 7).SequenceEqual("FVMETA1"u8.ToArray()) || file.Length != 55) throw new InvalidPasswordException();
    return (ReadBytes(file, SaltSize), ReadBytes(file, MacSize));
}
static byte[] ReadBytes(Stream stream, int count)
{
    var result = new byte[count];
    stream.ReadExactly(result);
    return result;
}
static long TotalBytes(string path, string searchPattern) => File.Exists(path)
    ? new FileInfo(path).Length
    : Directory.EnumerateFiles(path, searchPattern, SearchOption.AllDirectories).Sum(file => new FileInfo(file).Length);
static string DefaultDecryptDestination(string source, string desktop)
{
    if (File.Exists(source)) return desktop;
    var basePath = Path.Combine(desktop, $"decrypt_{DateTime.Now:yyyyMMdd_HHmmss}");
    if (!Directory.Exists(basePath) && !File.Exists(basePath)) return basePath;
    for (var index = 1; ; index++)
    {
        var candidate = $"{basePath}_{index}";
        if (!Directory.Exists(candidate) && !File.Exists(candidate)) return candidate;
    }
}
static string SourceName(string path)
{
    var trimmed = path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    return Path.GetFileName(trimmed);
}
static void CopyWithProgress(Stream source, Stream destination, ProgressReporter progress)
{
    var buffer = new byte[81920];
    int read;
    while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
    {
        destination.Write(buffer, 0, read);
        progress.Report(read);
    }
}
static string UniquePath(string path)
{
    if (!File.Exists(path)) return path;
    var dir = Path.GetDirectoryName(path)!; var stem = Path.GetFileNameWithoutExtension(path); var ext = Path.GetExtension(path);
    for (var i = 1; ; i++) { var candidate = Path.Combine(dir, $"{stem} ({i}){ext}"); if (!File.Exists(candidate)) return candidate; }
}
static bool IsSafeName(string name) => !string.IsNullOrWhiteSpace(name) && name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 && name is not "." and not "..";
static void DrainInput()
{
    if (!Console.IsInputRedirected)
    {
        while (Console.KeyAvailable) Console.ReadKey(intercept: true);
    }
}
static string Ask(string prompt, string? fallback = null)
{
    DrainInput();
    Console.Write($"{prompt}: ");
    var answer = Console.ReadLine()?.Trim().TrimStart('\uFEFF');
    return string.IsNullOrEmpty(answer) ? fallback ?? "" : answer;
}
static string ReadPassword(string prompt, bool showPassword)
{
    DrainInput();
    Console.Write(prompt);
    string password;
    if (Console.IsInputRedirected)
    {
        password = Console.ReadLine() ?? "";
    }
    else
    {
        var value = new StringBuilder(); ConsoleKeyInfo key;
        while ((key = Console.ReadKey(intercept: true)).Key != ConsoleKey.Enter)
        {
            if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            {
                value.Length--;
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                value.Append(key.KeyChar);
                Console.Write(showPassword ? key.KeyChar : '*');
            }
        }
        Console.WriteLine();
        password = value.ToString();
    }
    return password.TrimStart('\uFEFF');
}
static string ExpandPath(string path) => Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')));
sealed class InvalidPasswordException : Exception;
sealed class ProgressReporter(long total) : IDisposable
{
    private const int Width = 30;
    private long done;
    private int previousPercent = -1;
    public void Report(long bytes)
    {
        done += bytes;
        var percent = total == 0 ? 100 : (int)Math.Min(100, done * 100 / total);
        if (percent == previousPercent) return;
        previousPercent = percent;
        var filled = percent * Width / 100;
        Console.Write($"\r[{new string('#', filled)}{new string('-', Width - filled)}] {percent,3}%  {FormatSize(Math.Min(done, total))}/{FormatSize(total)}");
    }
    public void Complete() { if (previousPercent < 100) { done = total; Report(0); } Console.WriteLine(); }
    public void Dispose() { if (previousPercent >= 0 && previousPercent < 100) Console.WriteLine(); }
    private static string FormatSize(long bytes) => bytes < 1024 * 1024 ? $"{bytes / 1024d:F1} KB" : $"{bytes / 1024d / 1024d:F1} MB";
}
sealed class LimitedReadStream(Stream inner, long length, Action<long>? onRead = null) : Stream
{
    private long remaining = length;
    public override bool CanRead => inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => remaining;
    public override long Position { get => 0; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public override int Read(Span<byte> buffer)
    {
        if (remaining == 0) return 0;
        var read = inner.Read(buffer[..(int)Math.Min(buffer.Length, remaining)]);
        remaining -= read;
        if (read > 0) onRead?.Invoke(read);
        return read;
    }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    protected override void Dispose(bool disposing) { }
}
