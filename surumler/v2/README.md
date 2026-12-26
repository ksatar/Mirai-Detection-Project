# Mirai Detection Tool — v2

Bu klasör, Mirai Detection Project'in **ikinci sürümünü** içerir. Önceki sürümün dosyaları proje ana dizininde (`detector.py`, `README.md`, `tests/`) korunur; v2 bu klasörde bağımsız tutulur.

## Sürüm ve kapsam

- Seçilen olay: Mirai (2016) — Dyn Managed DNS saldırısı.
- Laboratuvar: İzole Docker Compose ağı ve simüle IoT Telnet hedefi.
- Python: 3.10 veya üzeri (Windows ortamında doğrulanan sürüm: 3.13.17).
- Harici Python paketi gerekmez; standart kütüphane kullanılır.
- Gerçek Mirai kodu çalıştırılmaz; komut çalıştırılmaz ve dosya indirilmez.

## v2'de yapılan sınırlı iyileştirmeler

1. **Hızlı brute-force kuralı korunur:** aynı kaynak IP ve hizmette 60 saniyede en az 2 başarısız giriş.
2. **Yavaş/dağıtılmış deneme kontrolü eklenir:** aynı hizmette 10 dakika içinde en az 5 başarısız giriş; olaylar farklı kaynak IP'lerden gelebilir.
3. **Varsayılan hesap alarmı:** yapılandırılmış varsayılan demo hesabı (`admin`) ile her başarılı girişte, önceki başarısız giriş şartı olmadan alarm.
4. **Alternatif aktarım göstergeleri:** `wget`, `curl`, `tftp`, `ftpget`, `busybox wget/tftp`, mutlak dosya yolları ve bilinen indirme/aktarım olay etiketleri.

Eşikler küçük eğitim laboratuvarı için başlangıç değerleridir; üretim ortamına doğrudan aktarılmamalıdır.

## Bu klasörden çalıştırma

PowerShell'de önce bu klasöre geçin:

```powershell
cd C:\Users\kagan\Mirai-Lab\surumler\v2
```

Python sürümünü kontrol edin:

```powershell
py --version
```

Otomatik testleri çalıştırın:

```powershell
py -m unittest discover -s tests -v
```

Pozitif örnek:

```powershell
py detector.py --input samples/positive_auth.log
```

Negatif örnek:

```powershell
py detector.py --input samples/negative_auth.log
```

Her alarm standart çıktıya ayrı bir JSON satırı olarak yazılır. Alarm bulunmazsa alarm satırı üretilmez.

## Dosya yapısı

```text
surumler/v2/
├── detector.py
├── README.md
├── requirements.txt
├── tests/test_detector.py
└── samples/
    ├── positive_auth.log
    └── negative_auth.log
```

Gün 6 test sonuç raporu proje ana dizininde `raporlar/gun-6/GUN-6-ATLATMA-VE-V2-RAPORU.md` konumundadır. Kanıt ekran görüntüleri `kanitlar/gun-6/` altındadır.

## Bilinen sınırlamalar

- Araç JSONL log analiz eder; PCAP'i veya süreç telemetrisini otomatik olarak incelemez.
- Geniş eşik, aynı hizmetteki meşru başarısız girişleri bir araya getirebilir.
- `admin` varsayılan hesabı laboratuvar konfigürasyonudur; gerçek ortama göre değiştirilmelidir.
- Komut eşleştirmesi bilinen komut adlarına dayanır; her gizleme veya alternatif aracı kapsadııı iddia edilmez.
- İndirme komutu/olay göstergesi saptanması, gerçek aktarım yapıldığını kanıtlamaz. Test kayıtlarında `executed=false` ve `network_request_made=false` korunur.
- Gün 6 akran testi yapılmamıştır; v2 kendi kendine kod incelemesi ve sentetik regresyon testleri ile doğrulanmıştır.
