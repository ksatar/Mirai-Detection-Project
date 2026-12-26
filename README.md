# Mirai Detection Project

Bireysel bitirme projesi: Mirai IoT botnet olayının analizi ve Python tabanlı tespit aracı geliştirilmesi.

## Proje kapsamı

- **Seçilen olay:** Mirai (2016)
- **İncelenen vaka:** 21 Ekim 2016 Dyn Managed DNS DDoS saldırısı
- **Laboratuvar:** Yalnızca izole Docker Compose ağı ve simüle IoT Telnet hedefi
- **Güvenlik sınırı:** Gerçek Mirai kodu kullanılmaz; komutlar çalıştırılmaz ve dosya indirilmez.

## Proje dosyaları

- `raporlar/gun-1/Ek-A-Olay-Analiz-Raporu.md` — Gün 1 olay analizi ve ATT&CK haritası
- `docker-compose.yml`, `SALDIRI-ADIMLARI.md`, `attacker/`, `target/`, `logs/`, `captures/` — Gün 2 izole laboratuvarı ve kanıtları
- `docs/gun-3/TASARIM-DOKUMANI.md`, `docs/gun-3/MIMARI-DIYAGRAM.md` — Gün 3 araç tasarımı
- `detector.py`, `tests/`, `samples/`, `requirements.txt` — Gün 4 tespit aracı v1 ve otomatik testler

## Gün 4 – Tespit aracı v1

### Gereksinimler

- Python **3.10 veya üzeri**
- Üçüncü taraf Python paketi gerekmez; araç Python standart kütüphanesini kullanır.

Sürümü kontrol edin:

```powershell
py --version
```

Windows'ta `py` komutu yoksa `python --version` deneyin.

### Kullanım

Komutları `detector.py` dosyasının bulunduğu proje ana klasöründe çalıştırın.

Gün 2 laboratuvar logunu analiz etmek için:

```powershell
py detector.py --input logs/auth.log
```

Paketteki pozitif örneği analiz etmek için:

```powershell
py detector.py --input samples/positive_auth.log
```

Temiz/negatif örneği analiz etmek için:

```powershell
py detector.py --input samples/negative_auth.log
```

Her alarm standart çıktıya ayrı bir JSON satırı olarak yazılır (JSON Lines). Alarm bulunmazsa alarm satırı üretilmez. Hatalı veya zorunlu alanları eksik kayıtlar atlanır; atlanan kayıt sayısı standart hata akışında uyarı olarak bildirilir.

### Tespit kuralları

| Kural | Mantık | ATT&CK | Tür | Önem |
|---|---|---|---|---|
| `TELNET_BRUTE_FORCE` | Aynı kaynak IP ve servis için 60 saniyede en az 2 başarısız giriş | `T1110.001` | Davranış/eşik | `medium` |
| `DEFAULT_ACCOUNT_SUCCESS` | Aynı kaynak IP'de önceki 60 saniyede başarısız giriş varken `admin` hesabıyla başarılı giriş | `T1078.001` | Hesap imzası + olay korelasyonu | `high` |
| `POST_LOGIN_DOWNLOAD_COMMAND` | `simulated_download_command` olayı veya `wget`, `tftp`, `busybox wget` komut göstergesi | `T1105` (davranış benzerliği) | İmza | `high` |

Eşik değerleri küçük eğitim laboratuvarı örneğine göre seçilmiştir; üretim ortamları için evrensel eşik değildir.

### Alarm alanları

Her JSON alarmı şu alanları içerir:

- `timestamp`: alarm zamanı (UTC, ISO-8601)
- `source`: kaynak IP adresi
- `rule_name`: eşleşen kural
- `attack_technique_id`: MITRE ATT&CK teknik kimliği
- `severity`: önem derecesi
- `evidence`: eşleşmeyi destekleyen ham olay kaydı/kayıtları

### Otomatik testler

Testler saldırı içeren pozitif ve saldırı göstergesi içermeyen negatif örnekleri kullanır. Python standart kütüphanesindeki `unittest` kullanılır:

```powershell
py -m unittest discover -s tests -v
```

Beklenen sonuç: tüm testlerin `OK` ile tamamlanması.

### Bilinen sınırlamalar

- v1 yalnızca JSONL log dosyası analiz eder. Gün 2 PCAP dosyası saklanan destekleyici kanıttır; bu sürümde otomatik ayrıştırılmaz.
- Süreç telemetrisi toplanmadığı için süreç oluşturma/çalıştırma tespiti yapılmaz.
- Log parolayı içermez. `admin` hesabıyla başarılı giriş, laboratuvar yapılandırmasındaki varsayılan hesap bilgisine dayanarak gösterge kabul edilir; kullanılan parolanın gerçekten `admin` olduğu logdan kanıtlanamaz.
- Gün 2'deki indirme komutu yalnızca kayda alınmıştır. Örnek olayda `executed=false` ve `network_request_made=false`; gerçek dosya aktarımı yapılmamıştır. `T1105` eşlemesi bu nedenle davranış benzerliği olarak değerlendirilmelidir.
- Brute-force eşiği 60 saniyede 2 başarısız denemedir. Gün 5 yeniden oynatmasında yanlış pozitifler ayrıca değerlendirilmelidir.

## Günlük teslim yaklaşımı

Her günün çıktısı ayrı dosya/klasörler hâlinde tutulur. GitHub'a yeni veya güncellenmiş dosyalar ancak kullanıcı onayı alındıktan sonra yüklenir.

## Yapay Zekâ Kullanım Beyanı

Bu projenin geliştirilmesi sürecinde OpenAI ChatGPT yapay zekâ aracından destek alınmıştır.
