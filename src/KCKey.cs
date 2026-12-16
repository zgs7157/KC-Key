using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace KCKey
{
    // ================= 加密核心 =================
    internal static class Crypto
    {
        public const int SaltLen = 16;
        public const int IvLen = 16;
        public const int PwdCheckLen = 8;
        public const int MacLen = 32;
        public const int HeaderLen = 52; // 6 magic + 1 ver + 1 flags + 16 salt + 4 iter + 8 pwdcheck + 16 iv
        public const int DefaultIterations = 150000;
        public const string Ext = ".KC";        // 默认输出后缀
        public const string ExtLegacy = ".KFC";  // 旧版后缀，继续兼容，解密时无需改名

        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("KFCKEY");

        public class WrongPasswordException : Exception
        {
            public WrongPasswordException() : base("密码错误：该文件不是用这个密码加密的。") { }
        }
        public class CorruptFileException : Exception
        {
            public CorruptFileException(string m) : base(m) { }
        }

        // ---- PBKDF2-HMAC-SHA256（手写，保证只依赖 .NET 基础库）----
        public static byte[] Pbkdf2(byte[] pwd, byte[] salt, int iterations, int length)
        {
            using (HMACSHA256 h = new HMACSHA256(pwd))
            {
                int hLen = 32;
                int blocks = (length + hLen - 1) / hLen;
                byte[] acc = new byte[blocks * hLen];
                byte[] saltIdx = new byte[salt.Length + 4];
                Array.Copy(salt, saltIdx, salt.Length);
                for (int i = 1; i <= blocks; i++)
                {
                    saltIdx[salt.Length + 0] = (byte)(i >> 24);
                    saltIdx[salt.Length + 1] = (byte)(i >> 16);
                    saltIdx[salt.Length + 2] = (byte)(i >> 8);
                    saltIdx[salt.Length + 3] = (byte)(i);
                    byte[] u = h.ComputeHash(saltIdx);
                    byte[] t = (byte[])u.Clone();
                    for (int j = 1; j < iterations; j++)
                    {
                        u = h.ComputeHash(u);
                        for (int k = 0; k < hLen; k++) t[k] ^= u[k];
                    }
                    Array.Copy(t, 0, acc, (i - 1) * hLen, hLen);
                }
                byte[] outb = new byte[length];
                Array.Copy(acc, outb, length);
                return outb;
            }
        }

        private static byte[] Hmac(byte[] key, string label)
        {
            using (HMACSHA256 h = new HMACSHA256(key))
                return h.ComputeHash(Encoding.ASCII.GetBytes(label));
        }

        private static byte[] Sha256(byte[] data)
        {
            using (SHA256 s = SHA256.Create())
                return s.ComputeHash(data);
        }

        // 密码 -> 哈希(master) -> 加密密钥 / 校验密钥 / 密码校验值
        public static void DeriveKeys(string password, byte[] salt, int iterations,
            out byte[] encKey, out byte[] macKey, out byte[] pwdCheck)
        {
            byte[] master = Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, 32);
            encKey = Hmac(master, "KFC-ENC");
            macKey = Hmac(master, "KFC-MAC");
            byte[] h = Sha256(encKey);
            pwdCheck = new byte[PwdCheckLen];
            Array.Copy(h, pwdCheck, PwdCheckLen);
            Array.Clear(master, 0, master.Length);
        }

        private static bool FixedEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        private static byte[] BuildHeader(byte[] salt, int iterations, byte[] pwdCheck, byte[] iv, byte flags)
        {
            byte[] h = new byte[HeaderLen];
            int p = 0;
            Array.Copy(Magic, 0, h, p, 6); p += 6;
            h[p++] = 1;                       // 版本
            h[p++] = flags;                   // 标志位
            Array.Copy(salt, 0, h, p, SaltLen); p += SaltLen;
            h[p++] = (byte)(iterations >> 24);
            h[p++] = (byte)(iterations >> 16);
            h[p++] = (byte)(iterations >> 8);
            h[p++] = (byte)(iterations);
            Array.Copy(pwdCheck, 0, h, p, PwdCheckLen); p += PwdCheckLen;
            Array.Copy(iv, 0, h, p, IvLen);
            return h;
        }

        // ================= 加密 =================
        public static void EncryptFile(string inPath, string outPath, string password, bool hideName,
            Action<long, long> progress)
        {
            byte[] salt = RandomBytes(SaltLen);
            byte[] iv = RandomBytes(IvLen);
            byte[] encKey, macKey, pwdCheck;
            DeriveKeys(password, salt, DefaultIterations, out encKey, out macKey, out pwdCheck);

            byte flags = 0;
            if (hideName) flags |= 1;

            string name = Path.GetFileName(inPath);
            byte[] nameBytes = Encoding.UTF8.GetBytes(name);
            if (nameBytes.Length > 65535) throw new Exception("文件名过长");

            long total = new FileInfo(inPath).Length;

            using (FileStream fin = new FileStream(inPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
            using (FileStream fout = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
            {
                byte[] header = BuildHeader(salt, DefaultIterations, pwdCheck, iv, flags);
                fout.Write(header, 0, header.Length);

                using (HMACSHA256 mac = new HMACSHA256(macKey))
                using (Aes aes = new AesCryptoServiceProvider())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = encKey;
                    aes.IV = iv;
                    mac.TransformBlock(header, 0, HeaderLen, header, 0);

                    MacWriteStream mws = new MacWriteStream(fout, mac);
                    using (CryptoStream cs = new CryptoStream(mws, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        byte[] lenb = new byte[2];
                        lenb[0] = (byte)(nameBytes.Length >> 8);
                        lenb[1] = (byte)(nameBytes.Length);
                        cs.Write(lenb, 0, 2);
                        cs.Write(nameBytes, 0, nameBytes.Length);

                        byte[] buf = new byte[1 << 20];
                        long done = 0;
                        int n;
                        while ((n = fin.Read(buf, 0, buf.Length)) > 0)
                        {
                            cs.Write(buf, 0, n);
                            done += n;
                            if (progress != null) progress(done, total);
                        }
                        cs.FlushFinalBlock();
                    }
                    mac.TransformFinalBlock(new byte[0], 0, 0);
                    byte[] tag = mac.Hash;
                    fout.Write(tag, 0, tag.Length);
                }
            }
            Array.Clear(encKey, 0, encKey.Length);
            Array.Clear(macKey, 0, macKey.Length);
        }

        // ================= 解密 =================
        // 返回输出文件完整路径
        public static string DecryptFile(string inPath, string outDir, string password, Action<long, long> progress)
        {
            using (FileStream fin = new FileStream(inPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
            {
                long fileLen = fin.Length;
                if (fileLen < HeaderLen + MacLen) throw new CorruptFileException("不是有效的 KC 加密文件（长度不足），请确认这是 .KC 或 .KFC 文件。");

                byte[] header = new byte[HeaderLen];
                ReadExactly(fin, header, 0, HeaderLen);
                for (int i = 0; i < 6; i++)
                    if (header[i] != Magic[i]) throw new CorruptFileException("不是有效的 KC 加密文件（文件标识不匹配），请确认这是 .KC 或 .KFC 文件。");
                int ver = header[6];
                if (ver != 1) throw new CorruptFileException("加密文件版本不支持：" + ver);
                byte flags = header[7];
                byte[] salt = new byte[SaltLen];
                Array.Copy(header, 8, salt, 0, SaltLen);
                int iterations = (header[24] << 24) | (header[25] << 16) | (header[26] << 8) | header[27];
                byte[] pwdCheck = new byte[PwdCheckLen];
                Array.Copy(header, 28, pwdCheck, 0, PwdCheckLen);
                byte[] iv = new byte[IvLen];
                Array.Copy(header, 36, iv, 0, IvLen);

                long cipherLen = fileLen - HeaderLen - MacLen;

                byte[] encKey, macKey, myCheck;
                DeriveKeys(password, salt, iterations, out encKey, out macKey, out myCheck);
                if (!FixedEquals(pwdCheck, myCheck))
                {
                    Array.Clear(encKey, 0, encKey.Length);
                    Array.Clear(macKey, 0, macKey.Length);
                    throw new WrongPasswordException();
                }

                // 校验完整性（先验证再解密）
                byte[] storedTag = new byte[MacLen];
                fin.Position = HeaderLen + cipherLen;
                ReadExactly(fin, storedTag, 0, MacLen);
                using (HMACSHA256 mac = new HMACSHA256(macKey))
                {
                    mac.TransformBlock(header, 0, HeaderLen, header, 0);
                    fin.Position = HeaderLen;
                    byte[] buf = new byte[1 << 20];
                    byte[] scratch = new byte[1 << 20];
                    long left = cipherLen;
                    while (left > 0)
                    {
                        int want = (int)Math.Min(buf.Length, left);
                        int n = fin.Read(buf, 0, want);
                        if (n <= 0) break;
                        mac.TransformBlock(buf, 0, n, scratch, 0);
                        left -= n;
                    }
                    mac.TransformFinalBlock(new byte[0], 0, 0);
                    if (!FixedEquals(mac.Hash, storedTag))
                    {
                        Array.Clear(encKey, 0, encKey.Length);
                        Array.Clear(macKey, 0, macKey.Length);
                        throw new CorruptFileException("文件已损坏或被篡改（完整性校验失败）。");
                    }
                }

                // 解密到内存流读取文件名，再落盘
                fin.Position = HeaderLen;
                LimitedReadStream lim = new LimitedReadStream(fin, cipherLen);
                string outPath = null;
                using (Aes aes = new AesCryptoServiceProvider())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = encKey;
                    aes.IV = iv;
                    using (CryptoStream cs = new CryptoStream(lim, aes.CreateDecryptor(), CryptoStreamMode.Read))
                    {
                        byte[] lenb = new byte[2];
                        ReadExactly(cs, lenb, 0, 2);
                        int nameLen = (lenb[0] << 8) | lenb[1];
                        byte[] nameBytes = new byte[nameLen];
                        if (nameLen > 0) ReadExactly(cs, nameBytes, 0, nameLen);
                        string name = Encoding.UTF8.GetString(nameBytes);
                        name = SafeName(name);
                        if (name.Length == 0) name = "restored_" + DateTime.Now.ToString("yyyyMMdd_HHmmss");
                        outPath = UniquePath(Path.Combine(outDir, name));

                        long total = cipherLen;
                        long done = 0;
                        byte[] buf = new byte[1 << 20];
                        using (FileStream fo = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
                        {
                            int n;
                            while ((n = cs.Read(buf, 0, buf.Length)) > 0)
                            {
                                fo.Write(buf, 0, n);
                                done += n;
                                if (progress != null) progress(done, total);
                            }
                        }
                    }
                }
                Array.Clear(encKey, 0, encKey.Length);
                Array.Clear(macKey, 0, macKey.Length);
                return outPath;
            }
        }

        // ---- 工具方法 ----
        // 只看文件头判断是不是 KC-Key 加密文件（与后缀无关，改名也认得出）
        public static bool LooksEncrypted(string path)
        {
            try
            {
                using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (f.Length < HeaderLen + MacLen) return false;
                    byte[] h = new byte[6];
                    if (f.Read(h, 0, 6) != 6) return false;
                    for (int i = 0; i < 6; i++) if (h[i] != Magic[i]) return false;
                    return true;
                }
            }
            catch { return false; }
        }
        public static byte[] RandomBytes(int n)
        {
            byte[] b = new byte[n];
            using (RandomNumberGenerator r = RandomNumberGenerator.Create())
                r.GetBytes(b);
            return b;
        }

        public static void ReadExactly(Stream s, byte[] buf, int off, int count)
        {
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buf, off + got, count - got);
                if (n <= 0) throw new EndOfStreamException("文件意外结束。");
                got += n;
            }
        }

        public static string SafeName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "";
            name = Path.GetFileName(name);
            char[] bad = Path.GetInvalidFileNameChars();
            foreach (char c in bad) name = name.Replace(c, '_');
            return name.Trim();
        }

        public static string UniquePath(string path)
        {
            if (!File.Exists(path)) return path;
            string dir = Path.GetDirectoryName(path);
            string baseName = Path.GetFileNameWithoutExtension(path);
            string ext = Path.GetExtension(path);
            for (int i = 1; i < 10000; i++)
            {
                string p = Path.Combine(dir, baseName + " (" + i + ")" + ext);
                if (!File.Exists(p)) return p;
            }
            return Path.Combine(dir, baseName + "_" + DateTime.Now.Ticks + ext);
        }

        public static string StrongPassword(int len)
        {
            const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+";
            byte[] rnd = RandomBytes(len);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < len; i++) sb.Append(chars[rnd[i] % chars.Length]);
            return sb.ToString();
        }
    }

    // 写入时同时计算 HMAC 的流
    internal class MacWriteStream : Stream
    {
        private readonly Stream inner;
        private readonly HMACSHA256 mac;
        private byte[] scratch = new byte[0];

        public MacWriteStream(Stream inner, HMACSHA256 mac) { this.inner = inner; this.mac = mac; }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (scratch.Length < count) scratch = new byte[count];
            mac.TransformBlock(buffer, offset, count, scratch, 0);
            inner.Write(buffer, offset, count);
        }
        public override void Flush() { inner.Flush(); }
        public override bool CanRead { get { return false; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
    }

    // 只允许读取指定长度的包装流
    internal class LimitedReadStream : Stream
    {
        private readonly Stream inner;
        private long left;
        public LimitedReadStream(Stream inner, long length) { this.inner = inner; this.left = length; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (left <= 0) return 0;
            int want = (int)Math.Min(count, left);
            int n = inner.Read(buffer, offset, want);
            if (n > 0) left -= n;
            return n;
        }
        public override void Flush() { }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    }

    // ================= 主界面 =================
    internal class MainForm : Form
    {
        private static readonly Color Bg = Color.FromArgb(23, 24, 26);
        private static readonly Color PanelBg = Color.FromArgb(34, 36, 40);
        private static readonly Color Red = Color.FromArgb(228, 0, 43);
        private static readonly Color RedDim = Color.FromArgb(150, 0, 28);
        private static readonly Color Fg = Color.FromArgb(238, 238, 238);
        private static readonly Color FgDim = Color.FromArgb(150, 152, 158);

        private RadioButton rbEnc;
        private RadioButton rbDec;
        private ListBox lstFiles;
        private TextBox txtPwd;
        private TextBox txtPwd2;
        private Label lblPwd2;
        private CheckBox chkShow;
        private CheckBox chkDelete;
        private CheckBox chkHide;
        private Button btnStart;
        private Button btnAdd;
        private Button btnClear;
        private Button btnGen;
        private ProgressBar pb;
        private Label lblStatus;
        private bool busy = false;

        public MainForm(string[] initialFiles, bool decryptMode)
        {
            Text = "KC-Key 文件加密";
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ClientSize = new Size(690, 588);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Bg;
            ForeColor = Fg;
            Font = new Font("Microsoft YaHei UI", 9F);
            AllowDrop = true;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            BuildUi();

            if (decryptMode) rbDec.Checked = true; else rbEnc.Checked = true;
            if (initialFiles != null && initialFiles.Length > 0) AddFiles(initialFiles);
            UpdateMode();

            DragEnter += OnDragEnter;
            DragDrop += OnDragDrop;
            lstFiles.DragEnter += OnDragEnter;
            lstFiles.DragDrop += OnDragDrop;
            lstFiles.AllowDrop = true;
        }

        private void BuildUi()
        {
            // 顶部红色标题
            Panel head = new Panel();
            head.Dock = DockStyle.Top;
            head.Height = 84;
            head.BackColor = Red;
            Controls.Add(head);

            Label t1 = new Label();
            t1.Text = "KC-Key";
            t1.Font = new Font("Microsoft YaHei UI", 22F, FontStyle.Bold);
            t1.ForeColor = Color.White;
            t1.AutoSize = true;
            t1.Location = new Point(20, 12);
            head.Controls.Add(t1);

            Label t2 = new Label();
            t2.Text = "文件加密 · 密码即钥匙 · 输出 .KC（兼容 .KFC）";
            t2.Font = new Font("Microsoft YaHei UI", 9F);
            t2.ForeColor = Color.FromArgb(255, 220, 226);
            t2.AutoSize = true;
            t2.Location = new Point(22, 54);
            head.Controls.Add(t2);

            int y = 96;

            // 模式
            rbEnc = new RadioButton();
            rbEnc.Text = "加密文件 → .KC";
            rbEnc.Location = new Point(20, y);
            rbEnc.AutoSize = true;
            rbEnc.ForeColor = Fg;
            rbEnc.CheckedChanged += delegate { UpdateMode(); };
            Controls.Add(rbEnc);

            rbDec = new RadioButton();
            rbDec.Text = "解密 → 原文件（.KC / .KFC）";
            rbDec.Location = new Point(200, y);
            rbDec.AutoSize = true;
            rbDec.ForeColor = Fg;
            rbDec.CheckedChanged += delegate { UpdateMode(); };
            Controls.Add(rbDec);

            // 文件列表
            lstFiles = new ListBox();
            lstFiles.Location = new Point(20, y + 30);
            lstFiles.Size = new Size(650, 150);
            lstFiles.BackColor = PanelBg;
            lstFiles.ForeColor = Fg;
            lstFiles.BorderStyle = BorderStyle.None;
            lstFiles.IntegralHeight = false;
            lstFiles.AllowDrop = true;
            lstFiles.SelectionMode = SelectionMode.MultiExtended;
            Controls.Add(lstFiles);

            btnAdd = MakeButton("添加文件…", PanelBg, Fg);
            btnAdd.Location = new Point(20, y + 190);
            btnAdd.Size = new Size(110, 32);
            btnAdd.Click += delegate { OpenFiles(); };
            Controls.Add(btnAdd);

            btnClear = MakeButton("清空列表", PanelBg, Fg);
            btnClear.Location = new Point(140, y + 190);
            btnClear.Size = new Size(100, 32);
            btnClear.Click += delegate { if (!busy) lstFiles.Items.Clear(); };
            Controls.Add(btnClear);

            Label hint = new Label();
            hint.Text = "支持拖拽文件或文件夹到这里";
            hint.ForeColor = FgDim;
            hint.AutoSize = true;
            hint.Location = new Point(254, y + 199);
            Controls.Add(hint);

            // 密码区
            int py = y + 236;
            Label lp = new Label();
            lp.Text = "密码";
            lp.ForeColor = FgDim;
            lp.AutoSize = true;
            lp.Location = new Point(20, py + 6);
            Controls.Add(lp);

            txtPwd = new TextBox();
            txtPwd.Location = new Point(92, py);
            txtPwd.Size = new Size(358, 28);
            txtPwd.BackColor = PanelBg;
            txtPwd.ForeColor = Fg;
            txtPwd.BorderStyle = BorderStyle.FixedSingle;
            txtPwd.UseSystemPasswordChar = true;
            Controls.Add(txtPwd);

            chkShow = new CheckBox();
            chkShow.Text = "显示";
            chkShow.ForeColor = FgDim;
            chkShow.AutoSize = true;
            chkShow.Location = new Point(468, py + 5);
            chkShow.CheckedChanged += delegate { txtPwd.UseSystemPasswordChar = !chkShow.Checked; txtPwd2.UseSystemPasswordChar = !chkShow.Checked; };
            Controls.Add(chkShow);

            btnGen = MakeButton("随机", PanelBg, Fg);
            btnGen.Location = new Point(524, py - 1);
            btnGen.Size = new Size(100, 30);
            btnGen.Click += delegate
            {
                string p = Crypto.StrongPassword(18);
                txtPwd.Text = p; txtPwd2.Text = p; chkShow.Checked = true;
                lblStatus.Text = "已生成强密码，请务必抄下来： " + p;
                lblStatus.ForeColor = Color.FromArgb(255, 196, 0);
            };
            Controls.Add(btnGen);

            lblPwd2 = new Label();
            lblPwd2.Text = "确认密码";
            lblPwd2.ForeColor = FgDim;
            lblPwd2.AutoSize = true;
            lblPwd2.Location = new Point(20, py + 42);
            Controls.Add(lblPwd2);

            txtPwd2 = new TextBox();
            txtPwd2.Location = new Point(92, py + 36);
            txtPwd2.Size = new Size(358, 28);
            txtPwd2.BackColor = PanelBg;
            txtPwd2.ForeColor = Fg;
            txtPwd2.BorderStyle = BorderStyle.FixedSingle;
            txtPwd2.UseSystemPasswordChar = true;
            Controls.Add(txtPwd2);

            // 选项
            int oy = py + 78;
            chkHide = new CheckBox();
            chkHide.Text = "隐藏原文件名（.KC 使用随机文件名）";
            chkHide.ForeColor = FgDim;
            chkHide.AutoSize = true;
            chkHide.Location = new Point(20, oy);
            Controls.Add(chkHide);

            chkDelete = new CheckBox();
            chkDelete.Text = "成功后把源文件送入回收站";
            chkDelete.ForeColor = FgDim;
            chkDelete.AutoSize = true;
            chkDelete.Checked = true;
            chkDelete.Location = new Point(330, oy);
            Controls.Add(chkDelete);

            // 进度
            pb = new ProgressBar();
            pb.Location = new Point(20, oy + 32);
            pb.Size = new Size(650, 8);
            pb.Style = ProgressBarStyle.Continuous;
            Controls.Add(pb);

            lblStatus = new Label();
            lblStatus.Text = "就绪";
            lblStatus.ForeColor = FgDim;
            lblStatus.AutoSize = false;
            lblStatus.Location = new Point(20, oy + 46);
            lblStatus.Size = new Size(650, 22);
            Controls.Add(lblStatus);

            // 开始按钮
            btnStart = MakeButton("开始加密", Red, Color.White);
            btnStart.Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold);
            btnStart.Location = new Point(20, oy + 76);
            btnStart.Size = new Size(380, 46);
            btnStart.Click += delegate { StartJob(); };
            Controls.Add(btnStart);

            Button btnReg = MakeButton("注册右键菜单", PanelBg, Fg);
            btnReg.Location = new Point(410, oy + 76);
            btnReg.Size = new Size(130, 46);
            btnReg.Click += delegate { ShellMenu.Register(Application.ExecutablePath); Info("已注册并立即生效：\n\n· 任意文件右键 → 「KC 加密（→ .KC）」\n· .KC / .KFC 文件双击或右键 → 「KC 解密」\n· 两个后缀也出现在「打开方式」列表里"); };
            Controls.Add(btnReg);

            Button btnUnreg = MakeButton("注销", PanelBg, Fg);
            btnUnreg.Location = new Point(552, oy + 76);
            btnUnreg.Size = new Size(118, 46);
            btnUnreg.Click += delegate { ShellMenu.Unregister(); Info("已注销右键菜单。"); };
            Controls.Add(btnUnreg);

            // 底部说明
            Label foot = new Label();
            foot.Text = "密码只以 PBKDF2-SHA256 哈希参与运算；忘记密码无法恢复，无后门。";
            foot.ForeColor = FgDim;
            foot.AutoSize = false;
            foot.Location = new Point(20, oy + 132);
            foot.Size = new Size(650, 22);
            Controls.Add(foot);
        }

        private static Button MakeButton(string text, Color back, Color fore)
        {
            Button b = new Button();
            b.Text = text;
            b.BackColor = back;
            b.ForeColor = fore;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.Cursor = Cursors.Hand;
            b.Font = new Font("Microsoft YaHei UI", 9.5F);
            return b;
        }

        private void UpdateMode()
        {
            bool enc = rbEnc.Checked;
            txtPwd2.Visible = enc;
            lblPwd2.Visible = enc;
            chkHide.Visible = enc;
            btnStart.Text = enc ? "开始加密" : "开始解密";
            btnStart.BackColor = enc ? Red : RedDim;
            lblStatus.Text = enc ? "把要加密的文件拖进来，设置密码后点「开始加密」。" : "把 .KC 或 .KFC 文件拖进来，输入加密时的密码。";
            lblStatus.ForeColor = FgDim;
        }

        private void OpenFiles()
        {
            OpenFileDialog d = new OpenFileDialog();
            d.Multiselect = true;
            d.Filter = rbDec.Checked ? "KC 加密文件|*.KC;*.KFC;*.kc;*.kfc|所有文件|*.*" : "所有文件|*.*";
            if (d.ShowDialog() == DialogResult.OK) AddFiles(d.FileNames);
        }

        private void AddFiles(string[] paths)
        {
            foreach (string p in paths)
            {
                if (Directory.Exists(p))
                {
                    foreach (string f in Directory.GetFiles(p, "*", SearchOption.AllDirectories))
                        AddOne(f);
                }
                else AddOne(p);
            }
        }

        private void AddOne(string p)
        {
            bool looks = Crypto.LooksEncrypted(p);
            if (rbDec.Checked && !looks)
            {
                lblStatus.Text = "已跳过（不是 KC-Key 加密文件）：" + Path.GetFileName(p);
                return;
            }
            if (!rbDec.Checked && looks)
            {
                lblStatus.Text = "已跳过（这个文件已经是加密文件了，解密请切到解密模式）：" + Path.GetFileName(p);
                return;
            }
            if (!lstFiles.Items.Contains(p)) lstFiles.Items.Add(p);
        }

        private void OnDragEnter(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy;
        }

        private void OnDragDrop(object sender, DragEventArgs e)
        {
            string[] files = (string[])e.Data.GetData(DataFormats.FileDrop);
            if (files != null) AddFiles(files);
        }

        private void StartJob()
        {
            if (busy) return;
            if (lstFiles.Items.Count == 0) { Info("请先添加要处理的文件。"); return; }
            string pwd = txtPwd.Text;
            if (pwd.Length == 0) { Info("请输入密码。"); return; }
            bool enc = rbEnc.Checked;
            if (enc)
            {
                if (pwd.Length < 4) { Info("密码至少 4 位。"); return; }
                if (pwd != txtPwd2.Text) { Info("两次输入的密码不一致。"); return; }
            }

            List<string> files = new List<string>();
            foreach (object o in lstFiles.Items) files.Add((string)o);

            busy = true;
            btnStart.Enabled = false;
            pb.Value = 0;
            string password = pwd;
            bool hide = chkHide.Checked;
            bool del = chkDelete.Checked;

            Thread th = new Thread(delegate ()
            {
                int ok = 0; int fail = 0;
                StringBuilder errors = new StringBuilder();
                for (int i = 0; i < files.Count; i++)
                {
                    string f = files[i];
                    int idx = i;
                    SetStatus(string.Format("[{0}/{1}] 正在处理：{2}", idx + 1, files.Count, Path.GetFileName(f)), false);
                    try
                    {
                        if (enc)
                        {
                            string outPath = hide
                                ? Path.Combine(Path.GetDirectoryName(f), HexName() + Crypto.Ext)
                                : Crypto.UniquePath(f + Crypto.Ext);
                            Crypto.EncryptFile(f, outPath, password, hide, ProgressCb);
                            if (del) Recycle.Delete(f);
                            ok++;
                        }
                        else
                        {
                            string outPath = Crypto.DecryptFile(f, Path.GetDirectoryName(f), password, ProgressCb);
                            if (del) Recycle.Delete(f);
                            ok++;
                            SetStatus("已还原：" + Path.GetFileName(outPath), false);
                        }
                    }
                    catch (Crypto.WrongPasswordException)
                    {
                        fail++;
                        errors.AppendLine("· " + Path.GetFileName(f) + " → 密码错误");
                    }
                    catch (Exception ex)
                    {
                        fail++;
                        errors.AppendLine("· " + Path.GetFileName(f) + " → " + ex.Message);
                    }
                }
                Invoke((MethodInvoker)delegate
                {
                    busy = false;
                    btnStart.Enabled = true;
                    pb.Value = 100;
                    string s = string.Format("完成：成功 {0} 个，失败 {1} 个。", ok, fail);
                    lblStatus.Text = s;
                    lblStatus.ForeColor = fail > 0 ? Color.FromArgb(255, 120, 120) : Color.FromArgb(120, 230, 150);
                    if (fail > 0) MessageBox.Show(this, s + "\n\n" + errors.ToString(), "KC-Key", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else
                    {
                        lstFiles.Items.Clear();
                        txtPwd.Text = ""; txtPwd2.Text = "";
                    }
                });
            });
            th.IsBackground = true;
            th.Start();
        }

        private static string HexName()
        {
            byte[] b = Crypto.RandomBytes(8);
            StringBuilder sb = new StringBuilder();
            foreach (byte x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        private void ProgressCb(long done, long total)
        {
            int v = total > 0 ? (int)(done * 100 / total) : 0;
            if (pb.IsHandleCreated && v >= 0 && v <= 100)
            {
                try { BeginInvoke((MethodInvoker)delegate { if (v > pb.Value) pb.Value = v; }); }
                catch { }
            }
        }

        private void SetStatus(string s, bool warn)
        {
            if (IsHandleCreated)
            {
                try
                {
                    BeginInvoke((MethodInvoker)delegate
                    {
                        lblStatus.Text = s;
                        lblStatus.ForeColor = warn ? Color.FromArgb(255, 160, 120) : FgDim;
                    });
                }
                catch { }
            }
        }

        private void Info(string msg)
        {
            MessageBox.Show(this, msg, "KC-Key", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    // ================= 回收站删除 =================
    internal static class Recycle
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHFILEOPSTRUCT
        {
            public IntPtr hwnd;
            public uint wFunc;
            public string pFrom;
            public string pTo;
            public ushort fFlags;
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            public string lpszProgressTitle;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHFileOperation(ref SHFILEOPSTRUCT op);

        public static void Delete(string path)
        {
            try
            {
                SHFILEOPSTRUCT op = new SHFILEOPSTRUCT();
                op.wFunc = 3;      // FO_DELETE
                op.pFrom = path + "\0\0";
                op.fFlags = 0x40 | 0x10 | 0x04; // ALLOWUNDO | NOCONFIRMATION | SILENT
                int r = SHFileOperation(ref op);
                if (r != 0 || File.Exists(path)) File.Delete(path);
            }
            catch { try { File.Delete(path); } catch { } }
        }
    }

    // ================= 右键菜单 =================
    internal static class ShellMenu
    {
        private const string Base = @"Software\Classes";

        [System.Runtime.InteropServices.DllImport("shell32.dll")]
        private static extern void SHChangeNotify(int eventId, int flags, IntPtr item1, IntPtr item2);

        // 通知资源管理器：文件关联变了，立刻按新关联处理，不用注销或重启
        private static void NotifyShell()
        {
            try { SHChangeNotify(0x08000000 /*SHCNE_ASSOCCHANGED*/, 0x1000 /*SHCNF_IDLIST*/, IntPtr.Zero, IntPtr.Zero); }
            catch { }
        }

        public static void Register(string exe)
        {
            string q = "\"" + exe + "\"";
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(Base + @"\*\shell\KCKeyEncrypt"))
            {
                k.SetValue("", "KC 加密（→ .KC）");
                k.SetValue("Icon", q);
                using (Microsoft.Win32.RegistryKey c = k.CreateSubKey("command"))
                    c.SetValue("", q + " -encrypt \"%1\"");
            }
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(Base + @"\KCKey.EncFile"))
            {
                k.SetValue("", "KC 加密文件");
                using (Microsoft.Win32.RegistryKey c = k.CreateSubKey("DefaultIcon"))
                    c.SetValue("", q);
                using (Microsoft.Win32.RegistryKey c = k.CreateSubKey(@"shell\open\command"))
                    c.SetValue("", q + " -decrypt \"%1\"");
                using (Microsoft.Win32.RegistryKey c = k.CreateSubKey(@"shell\KCKeyDecrypt"))
                {
                    c.SetValue("", "KC 解密");
                    c.SetValue("Icon", q);
                    using (Microsoft.Win32.RegistryKey cc = c.CreateSubKey("command"))
                        cc.SetValue("", q + " -decrypt \"%1\"");
                }
            }
            // 两个后缀都挂上：.KC 是新的，.KFC 是旧版，双击都能解密
            // OpenWithProgids 保证程序也出现在「打开方式」列表里
            string[] exts = new string[] { ".KC", ".KFC" };
            foreach (string ext in exts)
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(Base + "\\" + ext))
                    k.SetValue("", "KCKey.EncFile");
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(Base + "\\" + ext + "\\OpenWithProgids"))
                    k.SetValue("KCKey.EncFile", new byte[0], Microsoft.Win32.RegistryValueKind.Binary);
            }
            NotifyShell();
        }

        public static void Unregister()
        {
            try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(Base + @"\*\shell\KCKeyEncrypt", false); } catch { }
            try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(Base + @"\KCKey.EncFile", false); } catch { }
            try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(Base + @"\.KC", false); } catch { }
            try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(Base + @"\.KFC", false); } catch { }
            NotifyShell();
        }
    }

    // ================= 入口 =================
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            try
            {
                if (args.Length >= 1)
                {
                    string a0 = args[0].ToLowerInvariant();
                    if (a0 == "--selftest") { Environment.ExitCode = SelfTest(); return; }
                    if (a0 == "--enc" && args.Length >= 4) { Crypto.EncryptFile(args[1], args[2], args[3], false, null); return; }
                    if (a0 == "--dec" && args.Length >= 4) { Crypto.DecryptFile(args[1], args[2], args[3], null); return; }
                    if (a0 == "--register")
                    {
                        ShellMenu.Register(args.Length >= 2 ? args[1] : Application.ExecutablePath);
                        return;
                    }
                    if (a0 == "--unregister") { ShellMenu.Unregister(); return; }

                    if ((a0 == "-encrypt" || a0 == "-decrypt") && args.Length >= 2)
                    {
                        Application.Run(new MainForm(new string[] { args[1] }, a0 == "-decrypt"));
                        return;
                    }
                }
                Application.Run(new MainForm(null, false));
            }
            catch (Exception ex)
            {
                bool cli = args != null && args.Length > 0 && args[0].StartsWith("-") && args[0].Length > 2 && args[0].Substring(0, 2) == "--";
                if (cli)
                {
                    try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "kc_cli_error.log"), DateTime.Now + " " + ex); } catch { }
                    Environment.ExitCode = 2;
                    return;
                }
                MessageBox.Show("出错了：\n" + ex.Message, "KC-Key", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Environment.ExitCode = 2;
            }
        }

        // 自检：加密 → 解密 → 比对，并验证错误密码被拒绝
        private static int SelfTest()
        {
            string dir = Path.Combine(Path.GetTempPath(), "kckey_selftest");
            try
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
                Directory.CreateDirectory(dir);
                string src = Path.Combine(dir, "测试样本.txt");
                StringBuilder sb = new StringBuilder();
                byte[] rnd = Crypto.RandomBytes(1024);
                for (int i = 0; i < 3000; i++) sb.AppendLine("KC-Key selftest line " + i + " " + BitConverter.ToString(rnd));
                File.WriteAllText(src, sb.ToString(), Encoding.UTF8);
                string hash0 = HashOf(src);

                string enc = src + Crypto.Ext;
                DateTime t0 = DateTime.Now;
                Crypto.EncryptFile(src, enc, "口令-Passw0rd!", false, null);
                double encMs = (DateTime.Now - t0).TotalMilliseconds;

                string outDir = Path.Combine(dir, "out");
                Directory.CreateDirectory(outDir);
                t0 = DateTime.Now;
                string dec = Crypto.DecryptFile(enc, outDir, "口令-Passw0rd!", null);
                double decMs = (DateTime.Now - t0).TotalMilliseconds;

                bool same = HashOf(dec) == hash0;
                bool wrongRejected = false;
                try { Crypto.DecryptFile(enc, outDir, "错误密码", null); }
                catch (Crypto.WrongPasswordException) { wrongRejected = true; }

                bool tamperRejected = false;
                string bad = Path.Combine(dir, "tamper.KFC");
                File.Copy(enc, bad, true);
                byte[] raw = File.ReadAllBytes(bad);
                raw[raw.Length - 40] ^= 0xFF;
                File.WriteAllBytes(bad, raw);
                // 篡改后密码正确但 MAC 失败
                try { Crypto.DecryptFile(bad, outDir, "口令-Passw0rd!", null); }
                catch (Crypto.CorruptFileException) { tamperRejected = true; }
                catch (Crypto.WrongPasswordException) { tamperRejected = false; }

                // 双后缀兼容：把同一个加密文件改成旧版 .KFC 名字，看能不能照样解开
                bool kfcOk = false;
                string legacy = Path.Combine(dir, "旧格式兼容.KFC");
                File.Copy(enc, legacy, true);
                string legacyOut = Path.Combine(dir, "out_legacy");
                Directory.CreateDirectory(legacyOut);
                string dec2 = Crypto.DecryptFile(legacy, legacyOut, "口令-Passw0rd!", null);
                kfcOk = File.Exists(dec2) && HashOf(dec2) == hash0;

                string log = string.Format(
                    "encrypt={0}ms decrypt={1}ms roundtrip_ok={2} wrongpwd_rejected={3} tamper_rejected={4} kfc_compat={5} size={6}",
                    (int)encMs, (int)decMs, same, wrongRejected, tamperRejected, kfcOk, new FileInfo(enc).Length);
                File.WriteAllText(Path.Combine(dir, "result.txt"), log);
                return (same && wrongRejected && tamperRejected && kfcOk) ? 0 : 1;
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(Path.Combine(dir, "result.txt"), "EXCEPTION: " + ex.ToString()); } catch { }
                return 3;
            }
        }

        private static string HashOf(string path)
        {
            using (SHA256 s = SHA256.Create())
            using (FileStream f = File.OpenRead(path))
                return BitConverter.ToString(s.ComputeHash(f));
        }
    }
}
