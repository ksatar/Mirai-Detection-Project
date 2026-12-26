# Mirai Detection Project — Final Rapor (Ek B)

**Hazırlayan:** Kağan SATAR  
**Öğrenci numarası:** —  
**Seçilen olay:** Mirai Botnet — 21 Ekim 2016 Dyn Managed DNS DDoS olayı  
**Rapor tarihi:** 26 Aralık 2026  
**Araç:** Mirai Detection Tool v1 ve v2

> Bu raporun sayfa düzenli, görselleri içeren 9 sayfalık PDF ve düzenlenebilir Word sürümü bu teslimle birlikte sağlanmıştır. Bu Markdown dosyası GitHub üzerinde raporun okunabilir kaynak kopyasıdır.

## 1. Yönetici Özeti

21 Ekim 2016 tarihinde Mirai IoT botnet'i, ele geçirilmiş ağ cihazlarından oluşan botnet'i Dyn'in Managed DNS altyapısına yöneltilen büyük ölçekli DDoS saldırılarında kullandı. Dyn, iki ana saldırı dalgası yaşandığını ve kaynakların önemli bölümünün Mirai tabanlı botnetlerden geldiğini bildirdi. DNS hizmetinin etkilenmesi, Dyn müşterilerinin alan adlarına erişimini yavaşlattı veya geçici olarak engelledi. [1, 9]

Bu projede olayın IoT cihazlarına erişim aşaması odak alındı: açık Telnet servisleri, varsayılan kimlik bilgileriyle giriş denemeleri ve başarılı girişten sonra görülen dosya indirme komutu göstergeleri. Davranışlar, gerçek zararlı yazılım çalıştırılmadan, yalnızca Docker Compose içindeki zararsız Telnet simülatörüyle yeniden üretildi. Hedef komut çalıştırmaz ve dosya indirmez.

Python tabanlı tespit aracı JSON Lines biçimindeki kimlik doğrulama kayıtlarını analiz eder. v1'de üç temel kural geliştirildi. v2'de yavaş ve farklı IP'lere dağıtılmış başarısız girişler, önceki başarısız giriş olmadan varsayılan hesapla başarılı oturum ve alternatif dosya aktarım komutu göstergeleri kapsama alındı.

| Ölçüm / çıktı | Doğrulanan sonuç |
|---|---|
| Gün 5 kontrollü yeniden oynatma | 4 log olayı; beklenen 3 alarmın 3'ü üretildi. |
| İlk brute-force eşiği | İlk başarısız girişten ikinci başarısız girişe 1,006 saniye. |
| Çevrimdışı analiz komut süresi | 118,36 ms; Python sürecinin başlatılmasını da içerir. |
| Gün 6 otomatik test paketi | 22 test / 22 başarılı. |
| Pozitif / negatif örnek | Pozitif: 3 alarm. Negatif: 0 alarm. |

Araç, kontrollü laboratuvar kaydında Telnet parola denemeleri ve varsayılan hesap kullanımını erken aşamada görünür kıldı. Ancak bu araç bir DDoS algılayıcısı veya otomatik engelleme sistemi değildir; üretim ortamında kullanılmadan önce daha geniş, etiketli veriyle değerlendirilmelidir.

**Kapsam notu:** PDF'deki Gün 6 akran eşleştirmesi bu çalışmada yapılmadı. Gün 6, kendi v1 kodunun incelenmesi ve sentetik regresyon testleriyle sınırlı tutuldu. Sonuçlar bağımsız akran testi başarısı olarak sunulmamaktadır.

## 2. Olay Analizi

### 2.1 Olayın özeti ve saldırı zinciri

Mirai, Linux tabanlı IoT cihazlarını uzaktan kontrol edilebilir botlara dönüştürmek üzere tasarlanmış çok bileşenli bir zararlı yazılımdır. Microsoft'un teknik açıklamasına göre Mirai, zayıf veya varsayılan kullanıcı adı/parolaları kullanarak TCP 23 ve 2323 üzerindeki Telnet servislerine sözlük saldırısı uygular; başarılı erişimden sonra yükleyici bileşenini kullanarak zararlı yazılımı cihaza aktarabilir. [2]

Bu olay tek bir yazılım CVE'sine dayanmamaktadır; temel zafiyet sınıfı, dışarı açık Telnet yönetimi ve değiştirilmemiş varsayılan kimlik bilgileridir.

Dyn'in olay sonrası analizi, 21 Ekim 2016'da 11:10–13:20 UTC ve 15:50–17:00 UTC arasında iki büyük saldırı dalgası yaşandığını; Managed DNS altyapısına TCP ve UDP paketleriyle, hedef port 53'e yönelen yüksek hacimli trafik geldiğini bildirir. Dyn, Mirai tabanlı botnetleri önemli kaynaklardan biri olarak tanımlamış; o tarihteki tahmininde en fazla 100.000 kötü niyetli uç noktadan söz etmiştir. Milyonlarca IP'den gelen trafiğin tamamı kötü niyetli değildi; DNS yeniden deneme trafiği de yükü artırmıştır. [1]

| Zaman (UTC) | Olay | Önemi |
|---|---|---|
| 21.10.2016 11:10 | Dyn ilk DDoS dalgasını izlemeye ve azaltmaya başladı. | İlk hizmet etkisi. |
| 13:20 | İlk dalga büyük ölçüde azaltıldı. | Müşterilerin DNS erişimi toparlandı. |
| 15:50 | İkinci, daha küresel dağılımlı dalga başladı. | Savunma kapsamı genişletildi. |
| 17:00 | İkinci dalga büyük ölçüde kontrol altına alındı. | Kalan etkiler bir süre daha sürdü. |
| 20:30 | Ek kaynaklardan gelen artık etkiler yaklaşık bu zamana kadar sürdü. | Olay sonrası izleme devam etti. |

### 2.2 MITRE ATT&CK eşlemesi

| Taktik / Teknik | Olaydaki karşılığı | Proje kapsamı |
|---|---|---|
| Discovery — T1046 | Açık Telnet servislerinin ağ taramasıyla belirlenmesi. [3] | Gerçek internet taraması yapılmadı; simülasyon doğrudan laboratuvar hedefini kullandı. |
| Credential Access — T1110.001 | Telnet üzerinde yaygın/varsayılan kimlik bilgilerini deneme. [4] | Loglardaki `auth_failed` olayları ve eşik kuralı hedeflendi. |
| Initial Access — T1078.001 | Değiştirilmemiş varsayılan hesapla geçerli oturum açma. [5] | `admin` demo hesabıyla `auth_success` olayı tespit edildi. |
| Impact — T1498.001 | Botnet üyelerinden yüksek hacimli doğrudan ağ trafiği. [6] | Gerçek DDoS veya trafik taşması üretilmedi; bu aşama araç kapsamı dışıdır. |

**Analitik ayrım:** Bu proje Mirai'nin botnet oluşturma öncesi kimlik doğrulama izlerini modeller. Dyn'e yöneltilen gerçek hacimli DNS DDoS saldırısını laboratuvarda yeniden üretmez ve ağ hacmi analizi yapmaz.

## 3. Lab Ortamı

Laboratuvar Windows üzerinde Docker Desktop ile çalıştırıldı. Docker Compose topolojisi üç servis içerir: sabit denemeleri yapan saldırı simülatörü, Telnet davranışını kaydeden hedef simülatörü ve TCP/2323 trafiğini PCAP'e yazan paket yakalama servisi. Docker ağı `internal: true` olarak tanımlandığı için laboratuvarın harici ağa yönlendirilmesi engellenmiştir.

| Bileşen | İmaj / yapılandırma | Görev |
|---|---|---|
| `attacker-sim` | `python:3.12-alpine`; attacker klasörü salt okunur bağlanır. | 3 sabit Telnet kimlik doğrulama denemesi yapar. |
| `iot-target` | `target/Dockerfile`; `python:3.12-alpine` + `tcpdump`; TCP/2323. | `admin/admin` demo girişini doğrular, olayları `logs/auth.log` dosyasına yazar. |
| `packet-capture` | Aynı hedef ağ ad alanını kullanır; tcpdump TCP/2323 filtresi. | `captures/mirai-lab.pcap` dosyasına paketleri kaydeder. |
| `lab_net` | Docker Compose internal network. | Servisleri izole eder; harici bağlantı hedeflenmez. |

### 3.1 Güvenli yeniden üretim

Simülatör sırasıyla `root` ve `user` hesaplarıyla başarısız giriş, ardından laboratuvara ait `admin/admin` demo bilgileriyle başarılı giriş yapar. Başarılı oturumdan sonra yalnızca `wget http://firmware.invalid/mirai-demo.bin` metni hedefe gönderilir. Hedef bu metni loglar; komutu çalıştırmaz ve URL'ye bağlantı kurmaz.

Gün 5 tekrarında hedef logu 4 JSONL olaya dönüştü: iki `auth_failed`, bir `auth_success` ve bir `simulated_download_command`. Aynı çalışmada 3.608 baytlık PCAP üretildi; tcpdump çıktısı `172.23.0.3` ile `172.23.0.2:2323` arasında TCP oturumlarını gösterdi. IP adresleri Docker ağına özgüdür ve sabit kabul edilmemelidir.

**Güvenlik sınırı:** Gerçek Mirai ikilisi, gerçek IoT cihazı, internet taraması, gerçek dosya aktarımı veya komut yürütme kullanılmadı. Paket yakalama yalnızca laboratuvarın TCP/2323 trafiğini içerir.

## 4. Tespit Aracı

### 4.1 Tasarım ve veri akışı

Araç Python 3.10+ ve standart kütüphane ile komut satırından çalışır. Birincil girdi `logs/auth.log` biçimindeki JSON Lines dosyasıdır. Dosya satır satır ayrıştırılır; `timestamp`, `source_ip`, `service` ve `event` alanları doğrulanır; zaman damgaları UTC'ye çevrilir; hatalı veya eksik satırlar atlanır ve sayılır. Tespit motoru kuralları çalıştırır ve eşleşmeleri JSON nesnesi olarak standart çıktıya yazar.

| Aşama | İşlev |
|---|---|
| Girdi | JSONL log dosyasını `--input` parametresiyle alır. |
| Ayrıştırma / doğrulama | JSON satırını okur, zorunlu alanları kontrol eder, zaman damgasını UTC'ye normalize eder. |
| Tespit motoru | Kimlik doğrulama eşiği, varsayılan hesap başarısı ve indirme göstergesi kurallarını çalıştırır. |
| Çıktı | `timestamp`, `source`, `rule_name`, `attack_technique_id`, `severity` ve `evidence` alanlarıyla JSON alarmı üretir. |

### 4.2 Kurallar ve gerekçeleri (v2)

| Kural | Mantık | ATT&CK / önem |
|---|---|---|
| `TELNET_BRUTE_FORCE` — hızlı | Aynı kaynak IP ve hizmette 60 saniyede en az 2 `auth_failed`. | T1110.001 / medium |
| `TELNET_BRUTE_FORCE` — geniş | Aynı hizmette 10 dakikada en az 5 `auth_failed`; IP'ler farklı olabilir. | T1110.001 / medium |
| `DEFAULT_ACCOUNT_SUCCESS` | Yapılandırılmış demo varsayılan hesabı `admin` ile her `auth_success`. Önceki başarısız giriş şartı yok. | T1078.001 / high |
| `POST_LOGIN_DOWNLOAD_COMMAND` | `wget`, `curl`, `tftp`, `ftpget`, BusyBox `wget/tftp` veya bilinen indirme/aktarım olay adı. | T1105 davranış benzerliği / high |

Hızlı eşik, Gün 2/5 laboratuvar tekrarındaki aynı kaynaklı tekrarları yakalar. Geniş eşik, 60 saniyeye sığmayan ve kaynak IP'lere dağıtılmış başarısız girişleri görünür kılar. Varsayılan hesap kuralı, başarılı `admin` oturumunu tek başına önemli sayar. Komut kuralı yaygın indirme aracı göstergelerini yakalar. Eşikler laboratuvar için başlangıç değeridir; üretim ortamına doğrudan taşınmamalıdır.

### 4.3 Örnek alarm çıktısı

```json
{
  "timestamp": "2026-12-23T14:53:54.928252Z",
  "source": "172.23.0.3",
  "rule_name": "TELNET_BRUTE_FORCE",
  "attack_technique_id": "T1110.001",
  "severity": "medium",
  "evidence": [
    {"timestamp": "2026-12-23T14:53:53.923233Z", "source_ip": "172.23.0.3", "service": "telnet-simulator", "event": "auth_failed", "username": "root"},
    {"timestamp": "2026-12-23T14:53:54.928252Z", "source_ip": "172.23.0.3", "service": "telnet-simulator", "event": "auth_failed", "username": "user"}
  ]
}
```

Not: `evidence` alanında eşleşen JSON kayıtları gösterilir. T1105 alarmı bu laboratuvarda gerçek dosya transferi kanıtı değil, komut/olay göstergesi olarak yorumlanmalıdır.

## 5. Sonuçlar

### 5.1 Gün 5 yeniden oynatma ve hangi adımda yakalandı?

25 Aralık 2026 tarihli kontrollü tekrar, tek simüle Telnet hedefinde üç giriş denemesi ve oturum sonrası bir komut göstergesi içerdi. İlk iki bağlantı istemci tarafında "Connection reset by peer" ile sonlandı; buna rağmen hedef `auth_failed` kayıtlarını yazdı. Üçüncü deneme `admin` ile başarılı oldu. Ardından gönderilen wget metni yalnızca loglandı.

| Sıra / UTC | Kayıt | Araç sonucu |
|---|---|---|
| 09:26:16.816371 | `auth_failed / root` | İlk deneme; eşik dolmadı, alarm yok. |
| 09:26:17.822430 | `auth_failed / user` | `TELNET_BRUTE_FORCE / medium` alarmı. |
| 09:26:18.827689 | `auth_success / admin` | `DEFAULT_ACCOUNT_SUCCESS / high` alarmı. |
| 09:26:18.830579 | `simulated_download_command / wget` | `POST_LOGIN_DOWNLOAD_COMMAND / high`; `executed=false`, `network_request_made=false`. |

### 5.2 Tespit süresi

| Ölçüm | Süre | Açıklama |
|---|---:|---|
| İlk failed → brute-force eşiği | 1,006059 sn | İkinci başarısız giriş geldiğinde eşik tetiklendi. |
| İkinci failed → admin success | 1,005259 sn | Sonraki başarılı girişin loga düşmesine kadar. |
| Admin success → indirme göstergesi | 0,002890 sn | Simüle komut olayının farkı. |
| İlk failed → son olay | 2,014208 sn | Bu tekrarın toplam olay aralığı. |
| Batch CLI ölçümü | 118,3634 ms | 4 log satırının çevrimdışı analizi; Python başlatma süresini de içerir. |

### 5.3 Yanlış pozitif / yanlış negatif değerlendirmesi

Sağlanan pozitif tekrar dosyasında beklenen üç alarmın tamamı üretildi (3/3). Sağlanan küçük negatif örnekte alarm oluşmadı (0 alarm). Gün 6 v2 test paketi de 22/22 başarılı sonuç verdi. Bu sayılar yalnızca kullanılan örnekler ve test senaryoları için geçerlidir.

**Oranların yorumu:** Etiketli, büyük ve temsil gücü olan benign/malicious veri kümesi bulunmadığından genel false-positive rate (FPR) veya false-negative rate (FNR) yüzdesi hesaplanamaz. "Negatif örnekte 0 alarm" üretim ortamında yanlış pozitif oranı %0 demek değildir. Aynı şekilde tek pozitif tekrar, genellenebilir %100 tespit oranı kanıtı değildir.

Araç dosya tabanlı JSONL analiz eder. Canlı akışta gecikme, gerçek PCAP ayrıştırması veya DDoS trafik hacmi tespiti ölçülmemiştir.

## 6. Atlatma Günü Bulguları

PDF'nin öngördüğü akran eşleştirmesi yapılmadı. Bu nedenle başka bir öğrencinin aracı incelenmedi ve gerçek bir akran atlatması yaşanmadı. Çalışma kapsamı doğrultusunda v1 kaynak kodu gözden geçirildi; v1'in zaman penceresi, IP gruplaması, varsayılan hesap önkoşulu ve sınırlı komut imzaları sentetik regresyon senaryolarıyla sınandı. Aşağıdaki zamanlar canlı saldırı zamanı değil, test verisinde oluşturulan UTC zamanlarıdır.

| Test | v1'deki açık / senaryo | v2 yaması ve sonuç |
|---|---|---|
| AT-01 — Yavaşlatma + IP dağıtımı | v1 yalnızca aynı IP/hizmet için 60 saniyede 2 başarısız giriş arıyordu. | Aynı hizmette 10 dakikada 5 başarısız giriş için geniş pencere eklendi. 5 farklı IP ve 2 dk aralıklı sentetik olay 1 alarm üretti. |
| AT-02 — Eşik altı kontrol | Aşırı hassasiyetin önlenmesi. | 4 ayrı IP'den 4 başarısız giriş alarm üretmedi; 5 olay eşiği doğrulandı. |
| AT-03 — Hızlı tekrar | Aynı oturumda geniş eşik alarmının ikinci kez üretilmesi riski. | Hızlı kuralın alarmı korunurken aynı burst için yinelenen geniş alarm engellendi. |
| AT-04 — Ön başarısızlık olmadan admin | v1 aynı IP'den önceki failed olayı arıyordu. | Varsayılan hesap admin ile `auth_success` tek başına high alarm üretti. |
| AT-05 — Alternatif komut/olay adları | v1'in wget/tftp odaklı dar imzası. | curl, ftpget, BusyBox tftp, mutlak yol, harf duyarsızlığı ve file_transfer olayı test edildi. |

### 6.1 Regresyon testi sonucu

Komut: `py -m unittest discover -s tests -v`. Windows PowerShell çıktısı 22 testin tamamının OK olduğunu ve toplam test süresinin 0,022 saniye olduğunu gösterdi. Pozitif örnek 3 alarm üretti; negatif örnek, doğru komut tek kez çalıştırıldığında hiç alarm üretmeden sonlandı.

| Test kümesi | Kapsam |
|---|---|
| Hızlı eşik | Aynı kaynak/hizmet; 60 sn sınırı; tek burst için tek alarm. |
| Geniş eşik | 5 başarısız / 10 dk / farklı kaynak IP; 4 olayda alarm yok. |
| Varsayılan hesap | Ön başarısız giriş olmadan admin başarısı; büyük/küçük harf; normal hesapta alarm yok. |
| İndirme göstergeleri | curl, ftpget, BusyBox tftp, mutlak yol, event alias ve simülasyon bayrakları. |
| Sağlamlık / CLI | Bozuk JSONL satırları, zorunlu alarm alanları, eksik dosya hata kodu ve JSON çıktı satırları. |

**Gün 6 değerlendirmesi:** v2, belirtilen üç kod inceleme açığını kapatacak yönde iyileştirildi. Ancak akran testi yapılmadığı ve varyasyonlar sentetik olduğu için "tam atlatma dayanıklılığı" iddiası kurulamaz.

## 7. Dersler ve Kalıcı Önlemler

### 7.1 "O gün orada olsaydım..."

SOC analisti olarak ilk hedefim, DDoS dalgası başlamadan önce botnet'e cihaz kazandırılmasını engellemek olurdu. IoT varlık envanterinden dışarı açık Telnet servislerini belirler, varsayılan hesapları kaldırır/değiştirir ve tekrarlanan başarısız girişler ile varsayılan hesap başarılarını merkezi loglarda ilişkilendirirdim. Bu laboratuvar eşiklerinde ilk başarısız girişten yaklaşık 1 saniye sonra ikinci başarısız giriş geldiğinde ilk alarm üretildi. Üretim ortamında alarmı cihaz sahibi ve ağ ekibiyle doğrular; ilgili cihazın yönetim arayüzünü güvenilir yönetim ağıyla sınırlar ve gerekirse cihazı karantinaya alırdım.

Dyn seviyesindeki etkide tek cihazı engellemek yeterli olmazdı. DNS hizmet sağlayıcısı, ISP ve DDoS azaltma sağlayıcılarıyla birlikte trafik şekillendirme, anycast yönlendirme ayarı, filtreleme ve scrubbing gibi upstream önlemleri devreye alırdım. Dyn de olay sonrası analizinde çok katmanlı azaltma yöntemleri kullandığını belirtmiştir. [1]

### 7.2 Kuruma önerilen kalıcı önlemler

| Öncelik | Önlem | Amaç |
|---|---|---|
| 1 — Kritik | Varsayılan parolaları kurulumda zorunlu değiştir; cihaz başına benzersiz parola; merkezi sır yönetimi. | İlk erişim yüzeyini daraltmak. [7, 8] |
| 1 — Kritik | Telnet'i kapat; gerekiyorsa sadece yönetim VLAN'ından, VPN/SSH gibi şifreli ve kısıtlı yöntemlerle erişim ver. | İnternete açık düz metin yönetimini önlemek. [8] |
| 2 — Yüksek | IoT cihazlarını ayrı VLAN/segmentte tut; sadece gerekli DNS, NTP ve işlev trafiğine çıkış izni ver. | Ele geçirilen cihazın yayılmasını ve C2 iletişimini sınırlamak. |
| 2 — Yüksek | Firmware güncellemelerini ve EOL cihazların yenilenmesini yöneten varlık süreci kur. | Bilinen zayıflıkları ve destek dışı cihazları azaltmak. [7, 8] |
| 2 — Yüksek | Başarısız giriş, varsayılan hesap başarısı ve indirme göstergelerini SIEM/log platformunda ilişkilendir. | Erken uyarı ve olay müdahalesi. |
| 3 — Orta | DNS/NetFlow telemetrisi, anormal egress ve yüksek hacimli trafik eşikleri; upstream DDoS tatbikatı. | Botnet kaynaklı etkiyi ve servis kesintisini azaltmak. [6] |

### 7.3 Projenin sınırları ve sonuç

Geliştirilen araç, belirli Telnet kimlik doğrulama ve komut göstergesi loglarını analiz eden küçük bir eğitim dedektörüdür. DDoS akış analizi, PCAP içeriğinin otomatik yorumlanması, süreç telemetrisi, gerçek cihaz izolasyonu veya otomatik engelleme yapmaz. `admin` parolasının varsayılan olduğu bilgisi laboratuvar yapılandırmasına dayanır; parola logda tutulmadığı için araç parolanın kendisini kanıtlayamaz. Bu nedenle araç, üretim SOC çözümü değil, belirli log izlerinin nasıl kurala dönüştürülebileceğini gösteren bir prototiptir.

**Genel sonuç:** Gün 1–6 çıktıları bir araya getirilerek Mirai'nin IoT cihazı ele geçirme öncesi aşamasına yönelik bir tespit prototipi geliştirildi. Kontrollü tekrar ve sentetik regresyon testleri, kuralların tasarlanan örneklerde çalıştığını gösterdi. Gerçek ortamda uygulanmadan önce daha geniş veri, kurumsal eşikler ve akran/bağımsız test gereklidir.

## 8. Ekler

### 8.1 Kod deposu ve teslim bağlantıları

- [GitHub deposu (private)](https://github.com/ksatar/Mirai-Detection-Project)
- [V2 kaynak kodu](https://github.com/ksatar/Mirai-Detection-Project/tree/main/surumler/v2)
- [Gün 1 olay analizi](https://github.com/ksatar/Mirai-Detection-Project/blob/main/raporlar/gun-1/Ek-A-Olay-Analiz-Raporu.md)
- [Gün 3 tasarım ve mimari](https://github.com/ksatar/Mirai-Detection-Project/tree/main/docs/gun-3)
- [Gün 5 tespit sonuçları](https://github.com/ksatar/Mirai-Detection-Project/blob/main/raporlar/gun-5/GUN-5-TESPIT-SONUCLARI.md)
- [Gün 6 v2 ve regresyon raporu](https://github.com/ksatar/Mirai-Detection-Project/blob/main/raporlar/gun-6/GUN-6-ATLATMA-VE-V2-RAPORU.md)
- [Gün 5 kanıtları](https://github.com/ksatar/Mirai-Detection-Project/tree/main/kanitlar/gun-5)
- [Gün 6 kanıtları](https://github.com/ksatar/Mirai-Detection-Project/tree/main/kanitlar/gun-6)
- Gün 6 GitHub commit'i: `500366bf99ec8c31dbdc6025824f5ed84a698a6a`. V1 kök dosyaları korunmuş; v2 `surumler/v2/` altında ayrı tutulmuştur.

### 8.2 Seçili ekran görüntüsü kanıtları

Final PDF sürümünde Gün 5 simülatör çıktısı, Gün 6 otomatik testleri (22/22), pozitif örnekte üç alarm ve negatif örnekte sıfır alarm görselleri bulunmaktadır.

### 8.3 Kaynakça

1. Dyn. "Dyn Analysis Summary of Friday October 21 Attack" (2016). [Kaynak](https://web.archive.org/web/20200625183317/https://dyn.com/blog/dyn-analysis-summary-of-friday-october-21-attack/).
2. Microsoft Security Intelligence. "Backdoor:Linux/Mirai.A" (19.10.2016; 15.09.2017 güncellemesi). [Kaynak](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Backdoor%3ALinux%2FMirai.A).
3. MITRE ATT&CK. T1046 — Network Service Discovery. [Kaynak](https://attack.mitre.org/techniques/T1046/).
4. MITRE ATT&CK. T1110.001 — Password Guessing. [Kaynak](https://attack.mitre.org/techniques/T1110/001/).
5. MITRE ATT&CK. T1078.001 — Default Accounts. [Kaynak](https://attack.mitre.org/techniques/T1078/001/).
6. MITRE ATT&CK. T1498.001 — Direct Network Flood. [Kaynak](https://attack.mitre.org/techniques/T1498/001/).
7. CERT-In. CIAD-2016-0086 — Mirai Malware.
8. Cyber Swachhta Kendra. "Mirai Botnet affecting IoT devices."
9. ThousandEyes. "The DDoS Attack on Dyn's DNS Infrastructure." [Kaynak](https://www.thousandeyes.com/blog/dyn-dns-ddos-attack).
10. Unityverse Academy. "Bireysel Bitirme Projesi — Geri Dön ve Durdur," v1.0 (Aralık 2026), s. 2–9, Ek B.

Kaynaklara son erişim: 26 Aralık 2026. Olay zaman çizelgesi ve Dyn'in olay sonrası savunma yöntemleri birincil Dyn analizine dayandırılmıştır; saldırı kaynaklarının kesin kimliği veya motivasyonu hakkında tahmin yapılmamıştır.
