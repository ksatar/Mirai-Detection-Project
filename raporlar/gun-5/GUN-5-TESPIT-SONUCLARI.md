# Gün 5 – Yeniden Oynatma ve Tespit Sonuçları

**Proje:** Mirai Detection Project  
**Öğrenci:** Kağan SATAR  
**Seçilen olay:** Mirai Botnet – 21 Ekim 2016 Dyn Managed DNS saldırısı  
**Araç sürümü:** Gün 4 – Mirai Detection Tool v1  
**Çalışma ortamı:** İzole Docker Compose laboratuvarı  
**Uygulama tarihi:** 25 Aralık 2026  

## 1. Amaç ve kapsam

Gün 2'de hazırlanan güvenli Telnet saldırı simülasyonu izole Docker Compose laboratuvarında bir kez daha çalıştırılmıştır. Yeni oluşan JSONL kayıtları Gün 4'te geliştirilen `detector.py` ile analiz edilmiştir. Üç tespit kuralının hangi olay aşamasında alarm verdiği, negatif örnek üzerindeki sonuç, çevrimdışı analiz süresi ve PCAP kanıtı kaydedilmiştir.

Bu laboratuvar gerçek Mirai kodu çalıştırmaz. İndirme komutu yalnızca loga yazılır; komut çalıştırılmaz ve ağ isteği yapılmaz.

## 2. Tekrar oynatma adımları

1. Gün 2'den kalan `logs/auth.log` ve `captures/mirai-lab.pcap` dosyaları `gun-5-yedek-20261225-121904` klasörüne kopyalanmıştır.
2. Eski `auth.log` temizlenmiştir; önceki log kopyası yedekte korunmuştur.
3. Docker Compose servislerinin üçü de çalışır durumda doğrulanmıştır. Laboratuvar ağı `internal: true` olarak kalmıştır.
4. `docker compose exec attacker-sim python /lab/simulate.py` komutu bir kez çalıştırılmıştır.
5. Simülatör çıktısında ilk iki bağlantı için `Connection reset by peer` görülmüş, üçüncü `admin` denemesi başarılı olmuştur. Hedef logu iki başarısız giriş, bir başarılı giriş ve bir simüle indirme komutunu kaydetmiştir.
6. `py detector.py --input logs/auth.log` komutu çalıştırılmış ve üç alarm elde edilmiştir.
7. Paket yakalama durdurulmuş; yeni PCAP dosyası 3.608 bayt olarak doğrulanmış ve `tcpdump` ile okunarak Telnet simülatörünün TCP/2323 trafiği teyit edilmiştir.
8. Negatif örnek `py detector.py --input samples/negative_auth.log` ile analiz edilmiş; çıktı oluşmamış, yani alarm sayısı sıfır olmuştur.

## 3. Gerçek olay zaman çizelgesi

Aşağıdaki zamanlar `auth.log` içindeki UTC zaman damgalarıdır.

| Sıra | Simülasyon aşaması | Log olayı | Kaydedilen zaman (UTC) | Gözlem |
|---:|---|---|---|---|
| 1 | İlk başarısız kimlik doğrulama | `auth_failed` (`root`) | `2026-12-25 09:26:16.816371` | Tek başına eşik alarmı oluşturmadı. |
| 2 | İkinci başarısız kimlik doğrulama | `auth_failed` (`user`) | `2026-12-25 09:26:17.822430` | `TELNET_BRUTE_FORCE` alarmı üretildi. |
| 3 | Demo varsayılan hesabıyla giriş | `auth_success` (`admin`) | `2026-12-25 09:26:18.827689` | `DEFAULT_ACCOUNT_SUCCESS` alarmı üretildi. |
| 4 | Oturum sonrası indirme komutu göstergesi | `simulated_download_command` | `2026-12-25 09:26:18.830579` | `POST_LOGIN_DOWNLOAD_COMMAND` alarmı üretildi. Gerçek aktarım olmadı. |

Olaylar arasındaki süreler:

- İlk ve ikinci başarısız giriş arasında: **1,006059 saniye**.
- İkinci başarısız giriş ile başarılı `admin` girişi arasında: **1,005259 saniye**.
- Başarılı giriş ile simüle indirme komutu arasında: **0,002890 saniye**.
- İlk başarısız girişten simüle indirme komutuna kadar: **2,014208 saniye**.

## 4. Tespit sonuç tablosu

| Deneme / aşama | Beklenen alarm | Gerçek alarm | Alarm zaman damgası (UTC) | Sonuç |
|---|---|---|---|---|
| İlk başarısız giriş | Alarm yok | Alarm yok | — | Beklendiği gibi; eşik henüz dolmadı. |
| İkinci başarısız giriş | `TELNET_BRUTE_FORCE` | `TELNET_BRUTE_FORCE` (`medium`) | `09:26:17.822430` | Başarılı. |
| `admin` başarılı girişi | `DEFAULT_ACCOUNT_SUCCESS` | `DEFAULT_ACCOUNT_SUCCESS` (`high`) | `09:26:18.827689` | Başarılı. |
| Simüle indirme komutu | `POST_LOGIN_DOWNLOAD_COMMAND` | `POST_LOGIN_DOWNLOAD_COMMAND` (`high`) | `09:26:18.830579` | Başarılı; kanıtta `executed=false` ve `network_request_made=false`. |

**Toplam beklenen alarm:** 3  
**Toplam üretilen alarm:** 3  
**Kaçırılan beklenen alarm (bu tekrar için):** 0  
**Tespit edilen aşamalar:** 3/3

Not: Alarm zaman damgaları, tespit edilen olayların log zaman damgalarıdır. Araç dosyayı çevrimdışı (batch) analiz ettiği için bu değerler canlı algılama gecikmesini göstermez.

## 5. Yanlış pozitif kontrolü

Negatif örnek `samples/negative_auth.log` analiz edilmiştir. Komut:

`py detector.py --input samples/negative_auth.log`

PowerShell yeni bir satıra dönmüş ve herhangi bir alarm veya hata çıktısı üretmemiştir.

- Negatif örnekte üretilen alarm sayısı: **0**
- Bu örnek üzerindeki yanlış pozitif sayısı: **0**
- Sonuç: Negatif örnek beklenen şekilde temiz kalmıştır.

Bu kontrol yalnızca sağlanan küçük negatif örnek için geçerlidir; üretim ortamı yanlış pozitif oranını temsil etmez.

## 6. Çalışma süresi ölçümü

Araç v1 log dosyasını çevrimdışı analiz eder. PowerShell'de `Measure-Command` ile ölçülen komut süresi:

- Analiz edilen kayıt sayısı: **4**
- Komutun toplam çalışma süresi: **118,3634 ms** (yaklaşık **118,36 ms**)
- Ölçüm komutu: `Measure-Command { py detector.py --input logs/auth.log | Out-Null } | Select-Object TotalMilliseconds`

Bu süre Python sürecinin başlatılmasını da içerir. Dolayısıyla canlı saldırıyı algılama gecikmesi veya yalnızca tespit mantığının çalışma süresi olarak yorumlanmamalıdır.

## 7. Ağ kanıtı (PCAP)

- Yeni `captures/mirai-lab.pcap` dosyasının boyutu: **3.608 bayt**.
- `tcpdump -nn -r /captures/mirai-lab.pcap` ile okuma başarılı olmuştur.
- Paket çıktısında `172.23.0.3` kaynak adresinden `172.23.0.2:2323` Telnet simülatörüne TCP bağlantıları ve iki yönlü veri paketleri görülmüştür.
- PCAP zamanları logdaki saldırı tekrarının UTC zamanlarıyla örtüşmektedir.

Önceki yerel PCAP dosyası tekrar oynatma öncesinde yalnızca 24 bayt olduğundan boş PCAP başlığı niteliğindeydi. Gün 2'nin önceki sıkıştırılmış PCAP kanıtı özel GitHub deposunda ayrıca bulunmaktadır; Gün 5'teki yeni ve kullanılabilir PCAP ise laboratuvar klasöründe oluşturulmuştur.

## 8. Kanıtlar

`kanitlar/gun-5/` klasöründe altı terminal ekran görüntüsü ve iki metin kanıt dökümü bulunur:

**Ekran görüntüleri:**
1. `01-simülasyon-ciktisi.png` — Simülatörün çalıştırılması ve üç denemenin özeti.
2. `02-gun5-auth-log.png` — Gün 5 `auth.log` içeriği.
3. `04-packet-capture-durduruldu.png` — Paket yakalama servisinin durdurulması.
4. `05-pcap-dosya-boyutu.png` — Yeni PCAP dosyasının boyutu.
5. `07-analiz-suresi-olcumu.png` — Çevrimdışı analiz süresinin PowerShell ölçümü.
6. `08-negatif-ornek-sifir-alarm.png` — Negatif örnekte sıfır alarm çıktısı.

**Metin kanıtları:**
- `03-tespit-alarm-ciktilari.md` — Üç JSON alarmının kural, zaman damgası, ATT&CK kimliği ve kanıt özeti.
- `06-pcap-tcpdump-paketleri.md` — `tcpdump` çıktısından TCP/2323 trafiğini doğrulayan seçilmiş satırlar ve açıklama.

Orijinal sekiz ekran görüntüsünün tamamı ayrıca teslim ZIP paketinde korunmuştur.

## 9. Değerlendirme

Bu tek kontrollü tekrar sırasında araç, tasarımda belirtilen üç aşamanın tamamında alarm üretmiştir: tekrarlanan başarısız Telnet girişleri, başarısız girişlerin ardından varsayılan demo hesabıyla başarılı giriş ve indirme komutu göstergesi. Beklenen üç alarmın tamamı elde edilmiş, bu tekrar için kaçırılan alarm görülmemiştir. Sağlanan küçük negatif örnekte alarm oluşmamıştır.

İlk iki bağlantıda simülatör terminali `Connection reset by peer` bildirmiştir; ancak hedef `auth_failed` kayıtlarını yazdığı için bu bağlantı kapanmaları tespit sonucunu engellememiştir. İndirme komutu yalnızca metin olarak loglanmıştır; `executed=false` ve `network_request_made=false` değerleri gerçek dosya indirme veya ağ isteği yapılmadığını doğrular.

Bu sonuçlar tek bir sabit ve küçük laboratuvar senaryosuna aittir. Daha geniş veri kümelerinde yanlış pozitif/negatif oranı veya gerçek ağlardaki performans hakkında genelleme yapılmamalıdır. Gün 6 atlatma denemeleri ve yamalar ayrı olarak kaydedilecektir.

## 10. Güvenlik ve veri bütünlüğü notu

Laboratuvar ağı `internal: true` olarak kalmıştır. Gerçek Mirai kodu kullanılmamış, gerçek hedef taranmamış, hiçbir komut çalıştırılmamış ve dosya indirilmemiştir. Gün 2'den kalan log ve PCAP dosyaları tekrar oynatma öncesinde zaman damgalı yedek klasörüne kopyalanmıştır.
