# FileVault

AES-256 kullanan dosya/klasör şifreleme konsol uygulaması. Her dosya için rastgele tuzdan ayrı anahtar türetilir. Tek dosyada kaynak adı korunur (`dosya.pdf.vault`); klasör işleminde kök klasör adı korunur, içindeki dosya ve klasör adları şifrelenir.

## Çalıştırma

```powershell
dotnet run -- encrypt
dotnet run -- decrypt
```

Şifre girerken karakterleri yıldız yerine görünür yapmak için `--show-password` ekleyin. Şifreleme işleminde uygulama şifreyi ikinci kez isteyerek doğrular:

```powershell
dotnet run -- encrypt --show-password
```

Komut, kaynak ve hedef yolları sırayla istenir. Yol boş bırakılırsa Masaüstü varsayılan olur. İsterseniz doğrudan da verebilirsiniz:

```powershell
dotnet run -- encrypt "C:\Kaynak" "C:\Hedef"
```

`decrypt` sırasında hedef yolu boş bırakırsanız, şifreli klasör Masaüstünde `decrypt_yyyyMMdd_HHmmss` adlı yeni bir klasöre; tek dosya ise doğrudan Masaüstüne özgün adıyla çıkarılır.

Derlenmiş EXE ile aynı kullanım geçerlidir:

```powershell
.\bin\Debug\net8.0\FileVault.exe encrypt "C:\Kaynak" "D:\Sifreli" --show-password
```

Şifreli bir klasör çözüldüğünde `.filevault.meta` dosyasının bulunduğu klasörü kaynak olarak verin. Yanlış şifre veya değiştirilmiş dosyada uygulama 5 saniye sonra hata verir.

> Not: Şifre unutulursa geri alma yöntemi yoktur. Kaynakları silmeden önce çözme işlemini doğrulayın.



###publish etme  

 Get-ChildItem .\publish\win-x64-net10 | Select-Object Name,Length; 'bad-command' | .\publish\win-x64-net10\FileVault.exe
