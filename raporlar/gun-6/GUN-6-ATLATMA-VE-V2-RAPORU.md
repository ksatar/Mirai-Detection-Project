# Gün 6 — V1 Zayıflık İncelemesi ve Dedektör v2

**Proje:** Mirai Detection Project  
**Öğrenci:** Kağan SATAR  
**Seçilen olay:** Mirai Botnet (2016) — Dyn Managed DNS saldırısı  
**Çalışma tarihi:** 26 Aralık 2026  
**Araç sürümü:** v2  
**Test ortamı:** Windows / Python 3.13.17; sentetik JSONL örnekleri

## 1. Kapsam ve yöntem

PDF'nin Gün 6 görevi, eğitmen eşleştirmesiyle akran araçlarının kontrollü biçimde denenmesini, denemelerin zaman/teknikle kaydedilmesini ve bulunan açıkların yamalanmasını öngörür. Bu çalışmada akran eşleştirmesi yapılmadı ve başka bir öğrencinin aracı incelenmedi. Kullanıcının belirlediği dar kapsam doğrultusunda kendi v1 dedektörümüzdeki üç zayıflık incelendi ve sentetik regresyon testleriyle kapatıldı.

Bu çalışma **akran testi değil, öz-inceleme ve sentetik regresyon testi** olarak değerlendirilmelidir; eğitmen akran testini ayrıca zorunlu tutuyorsa onun yerine geçmez. Gerçek Mirai kodu, gerçek IoT hedefi, dış ağ bağlantısı, dosya indirme veya komut yürütme kullanılmadı.

## 2. V1 zayıflıkları ve v2 yamaları

| İncelenen nokta | V1 davranışı | V2 değişikliği |
|---|---|---|
| Yavaşlatılmış denemeler | Aynı kaynak IP/hizmette 60 saniyede en az 2 başarısız giriş aranıyordu. | Hızlı kural korundu; aynı hizmette 10 dakikada en az 5 başarısız giriş için geniş pencere eklendi. |
| Kaynak IP değiştirme | Hızlı eşik her IP'yi ayrı izliyordu. | Geniş eşik aynı hizmette farklı IP'lerden gelen olayları birleştirir; her IP kanıtta korunur. |
| Varsayılan hesap başarısı | `admin` başarısı için önce aynı IP'den başarısız giriş gerekiyordu. | Yapılandırılmış varsayılan demo hesabıyla her başarılı giriş alarm üretir. |
| Alternatif aktarım göstergeleri | `wget`, `tftp` ve `busybox wget` sınırlıydı. | `curl`, `ftpget`, BusyBox `wget/tftp`, mutlak komut yolu ve bilinen indirme/aktarım olay adları eklendi. |

**V2 eşikleri:** Hızlı kural: aynı kaynak+hizmette 60 saniyede 2 başarısız giriş. Geniş kural: aynı hizmette 10 dakikada 5 başarısız giriş (farklı IP'ler olabilir). Varsayılan demo hesabı `admin` olarak yapılandırıldı.

## 3. Atlatma inceleme kayıtları

Aşağıdaki zamanlar test fonksiyonlarında kullanılan **sentetik UTC zamanlarıdır**; gerçek ağ saldırısı veya bağlantı zamanları değildir. Test komutları Windows bilgisayarında 26 Aralık 2026 tarihinde çalıştırıldı.

| Kayıt | Teknik | Sentetik olay zamanları (UTC) | Sonuç |
|---|---|---|---|
| AT-01 | Yavaşlatma + IP dağıtımı | 23.12.2026 10:00, 10:02, 10:04, 10:06, 10:08 | Beş başarısız olay beş ayrı IP'den, 2 dakika arayla verildi; geniş kural tek alarm üretti ve beş IP kanıtta kaldı. |
| AT-02 | Eşik altı kontrol | 23.12.2026 10:00–10:06 | Dört ayrı IP'den dört başarısız olay alarm üretmedi. |
| AT-03 | Hızlı tekrar / alarm çoğalmasını önleme | 23.12.2026 10:00:00–10:00:04 | Tek IP'den beş hızlı başarısız giriş için tek alarm üretildi. |
| AT-04 | Ön başarısız giriş olmadan varsayılan hesap | 23.12.2026 10:00:01 | Tek `admin` `auth_success` kaydı alarm üretti. |
| AT-05 | Alternatif komut/olay göstergeleri | 23.12.2026 10:00:00 | `curl`, `ftpget`, BusyBox `tftp`, mutlak komut yolu, harf varyantı ve `file_transfer` etiketi testleri alarm verdi. |

AT-01 aynı sentetik test senaryosuyla zaman penceresi ve kaynak IP birleştirmesini kontrol eder; canlı atlatma denemesi değildir.

## 4. Otomatik testler

Windows PowerShell'de `C:\Users\kagan\Mirai-Lab\surumler\v2` klasöründe şu komut çalıştırıldı:

```powershell
py -m unittest discover -s tests -v
```

**Sonuç: 22 test çalıştı, 22 başarılı, 0 başarısız.** Test süresi ekranda 0.022 saniye olarak görünüyor.

Testler hızlı eşik, geniş 10 dakikalık eşik, eşik altı negatif durum, birden çok IP, yinelenen alarmı önleme, önceki başarısızlık olmadan varsayılan hesap, alternatif indirme komutları/olay adları, JSON alarm şeması, bozuk kayıt atlama ve CLI hata davranışını kapsar.

## 5. Komut satırı doğrulaması

Pozitif örnek:

```powershell
py detector.py --input samples/positive_auth.log
```

Üç alarm üretildi:
1. `TELNET_BRUTE_FORCE` — T1110.001, medium.
2. `DEFAULT_ACCOUNT_SUCCESS` — T1078.001, high.
3. `POST_LOGIN_DOWNLOAD_COMMAND` — T1105, high.

İndirme göstergesinin kanıtında `executed=false` ve `network_request_made=false` korundu.

Negatif örnek:

```powershell
py detector.py --input samples/negative_auth.log
```

Araç hata veya alarm yazmadan PowerShell istemine döndü: **0 alarm**. İlk yanlışlıkla birleştirilmiş komut geçerli test sonucu sayılmadı.

## 6. Sürüm koruma

GitHub'daki v1 kök dosyaları (`detector.py`, `README.md`, `tests/`) değişmeden korunur. V2 yalnızca `surumler/v2/` altında tutulur. Gün 6 raporu `raporlar/gun-6/`, ekran görüntüleri `kanitlar/gun-6/` altında yer alır. Yerel `Mirai-Lab` klasöründe `.git` bulunmadığı için v1'i yerel ana dizine geri yüklemek bu teslim için gerekli değildir; kullanıcı v2'yi `surumler\v2` içinden çalıştırır.

## 7. Sınırlamalar

- Akran eşleştirmesi yapılmadı; bu çalışma PDF'deki akran testinin yerine geçmez.
- Geniş kural aynı hizmette 10 dakikada 5 başarısız olay arar; daha uzun aralığa yayılan veya 5'in altında kalan denemeleri kaçırabilir.
- Hizmet bazındaki korelasyon meşru kullanıcı hatalarını birleştirebilir; üretim ortamında eşik ayarlanmalıdır.
- `admin` varsayılan demo hesabı laboratuvar yapılandırmasıdır. Log parola saklamadığından kullanılan parolanın varsayılan olduğu tek başına logdan kanıtlanamaz.
- İndirme göstergesinin saptanması, tek başına gerçek dosya aktarımını kanıtlamaz. Laboratuvar verisinde çalıştırma ve ağ isteği bayrakları false durumundadır.
- Araç JSONL loglarını analiz eder; PCAP ve süreç telemetrisi otomatik analiz edilmez.

## 8. Sonuç

Üç belirlenen zayıflığa sınırlı yamalar uygulandı. Windows üzerinde 22/22 otomatik test geçti; pozitif örnek üç alarm, negatif örnek sıfır alarm üretti. Sonuçlar sentetik ve kontrollü testlerle sınırlıdır; tam atlatma direnci veya üretim başarımı iddiası taşımaz.
