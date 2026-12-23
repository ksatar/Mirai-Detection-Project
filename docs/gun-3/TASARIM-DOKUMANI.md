# Gün 3 – Mirai Tespit Aracı Tasarım Dokümanı

**Proje:** Mirai Detection Project  
**Öğrenci:** Kağan SATAR  
**Öğrenci numarası:**  
**Seçilen olay:** Mirai Botnet – 21 Ekim 2016 Dyn Managed DNS saldırısı  
**Tasarım sürümü:** v1 taslağı

## 1. Amaç ve kapsam

Bu tasarım, Gün 2'de kurulan izole Docker laboratuvarında üretilen Telnet kimlik doğrulama ve oturum sonrası davranış kayıtlarını inceleyerek Mirai ile ilişkili şüpheli davranışları tespit edecek Python komut satırı aracının ilk sürümünü tanımlar.

Araç yalnızca proje laboratuvarından alınan kayıtları analiz eder. Gerçek Mirai zararlı yazılımını çalıştırmaz, hedefe bağlanmaz, dosya indirmez ve sistem üzerinde komut yürütmez.

## 2. Veri kaynağı kararı

### Birincil girdi: `logs/auth.log`

- Biçim: JSON Lines (her satır bir JSON olay kaydıdır).
- Kullanılacak alanlar: `timestamp`, `source_ip`, `service`, `event`, `username`; varsa `command`, `executed` ve `network_request_made`.
- Tespit aracı v1'in zorunlu ve doğrudan girdisi bu dosyadır.
- Gün 2 örneği; iki `auth_failed`, bir `auth_success` ve bir `simulated_download_command` kaydı içerir.

### İkincil kanıt: `captures/mirai-lab.pcap.gz`

- Gün 2'de Telnet simülatörüne giden ve gelen TCP paketlerinin yakalandığını doğrulamak için saklanır.
- v1'in otomatik girdisi değildir; tasarım aşamasında log bulgularını destekleyen manuel ağ kanıtı olarak tutulur.
- Böylece Gün 4'te zorunlu girdi olarak JSONL log ayrıştırmasına odaklanılır ve gereksiz PCAP ayrıştırma bağımlılığı eklenmez.

### Kapsam dışı: süreç telemetrisi

Gün 2 laboratuvarında süreç oluşturma/çalıştırma telemetrisi üretilmedi. Bu nedenle süreç izleme v1'e dahil değildir. Simüle edilmiş indirme komutu yalnızca hedef servis tarafından loglanmıştır; çalıştırılmamış ve ağ isteği yapılmamıştır.

## 3. Girdi – işleme – çıktı akışı

1. Komut satırı, analiz edilecek JSONL dosyasının yolunu alır.
2. Dosya satır satır okunur; her satır JSON olarak ayrıştırılır.
3. Gerekli alanlar doğrulanır. Hatalı veya eksik kayıtlar güvenli biçimde atlanır ve ayrıştırma hata sayısı tutulur.
4. Zaman damgaları UTC olarak yorumlanır; olaylar kaynak IP ve zaman sırasına göre ilişkilendirilir.
5. Üç tespit kuralı uygulanır.
6. Her eşleşme JSON alarmı olarak standart çıktıya yazılır.

### Alarm şeması

Her alarm aşağıdaki alanları içerir:

| Alan | Açıklama |
|---|---|
| `timestamp` | Alarmı tetikleyen olayın UTC zaman damgası |
| `source` | Olay kaydındaki kaynak IP adresi |
| `rule_name` | Eşleşen tespit kuralının adı |
| `attack_technique_id` | İlişkili MITRE ATT&CK teknik kimliği |
| `severity` | `low`, `medium` veya `high` |
| `evidence` | Eşleşmeyi açıklayan olay alanları veya ilgili kayıtlar |

## 4. Tespit kuralları

Eşik değerleri laboratuvar örneğine göre başlangıç değerleridir; genel ağlar için evrensel eşik olarak kabul edilmez. Gün 5 yeniden oynatma sırasında yanlış pozitifler gözlemlenerek değerlendirilecektir.

### Kural 1 – Aynı kaynaktan tekrarlanan başarısız Telnet girişleri

- **Kural adı:** `TELNET_BRUTE_FORCE`
- **ATT&CK:** `T1110.001 – Password Guessing`
- **Mantık:** Aynı `source_ip` ve `service` için 60 saniyelik kayan pencerede en az 2 `auth_failed` olayı varsa alarm üret.
- **Başlangıç eşiği:** `failed_attempt_threshold = 2`, `window_seconds = 60`.
- **Tür:** Davranış/eşik tabanlı.
- **Önem:** `medium`.
- **Gerekçe:** Gün 2 laboratuvar örneğinde aynı kaynaktan iki başarısız giriş denemesi vardır. Bu eşik yalnızca laboratuvar demosunu yakalamak için seçilmiştir.

### Kural 2 – Önceki başarısız denemelerden sonra varsayılan demo hesabıyla başarılı giriş

- **Kural adı:** `DEFAULT_ACCOUNT_SUCCESS`
- **ATT&CK:** `T1078.001 – Default Accounts`
- **Mantık:** Aynı kaynak IP'den önceki 60 saniye içinde en az bir `auth_failed` olayı bulunuyorsa ve ardından laboratuvarda varsayılan demo hesabı olarak tanımlanan `admin` kullanıcısı için `auth_success` görülürse alarm üret.
- **Tür:** İmza tabanlı (hesap listesi) ve olay bağlamı korelasyonu.
- **Önem:** `high`.
- **Önemli sınırlama:** Log parolayı kaydetmez. Bu nedenle araç, parolanın gerçekten `admin` olduğunu yalnızca logdan kanıtlayamaz. `admin` hesabının varsayılan demo hesabı olduğu bilgisi laboratuvar yapılandırmasına dayanır; alarm bu bağlamla değerlendirilmelidir.

### Kural 3 – Başarılı oturum sonrasında dosya indirme komutu göstergesi

- **Kural adı:** `POST_LOGIN_DOWNLOAD_COMMAND`
- **ATT&CK:** `T1105 – Ingress Tool Transfer` (yalnızca davranış benzerliği; bu laboratuvar kaydında gerçek aktarım gerçekleşmemiştir).
- **Mantık:** `event == simulated_download_command` ise veya komut metni `wget`, `tftp` ya da `busybox wget` ile başlıyorsa alarm üret.
- **Tür:** İmza tabanlı.
- **Önem:** `high`.
- **Kanıt:** `command`, `executed` ve `network_request_made` alanları alarmda gösterilir.
- **Önemli sınırlama:** Gün 2 örneğinde `executed` ve `network_request_made` değerleri `false` olduğundan bu yalnızca simüle edilmiş komut girişimidir; gerçek dosya transferi değildir.

## 5. Sözde kod (pseudocode)

```text
FUNCTION analyze_jsonl(input_path):
    events = []
    parse_errors = 0

    FOR each line in input_path:
        TRY:
            event = parse_json(line)
            REQUIRE timestamp, source_ip, service, event
            event.timestamp = parse_as_utc(event.timestamp)
            events.append(event)
        CATCH parse_or_validation_error:
            parse_errors += 1
            CONTINUE

    sort events by timestamp
    alerts = []

    FOR each source_ip group:
        failed_events = events where event == "auth_failed"

        FOR each 60-second window:
            IF count(failed_events in window) >= 2:
                emit TELNET_BRUTE_FORCE alert
                evidence = matching failed event records

        FOR each event where event == "auth_success":
            IF username == configured_default_demo_account
               AND same source has auth_failed in previous 60 seconds:
                emit DEFAULT_ACCOUNT_SUCCESS alert
                evidence = failed records + success record

        FOR each event:
            command = lowercase(event.command or "")
            IF event.event == "simulated_download_command"
               OR command starts with "wget ", "tftp ", "busybox wget ":
                emit POST_LOGIN_DOWNLOAD_COMMAND alert
                evidence = command, executed, network_request_made

    WRITE each alert as one JSON object
    report parse_errors count
```

## 6. İlk örnek kayıt üzerinde beklenen sonuç

Gün 2'de alınan `auth.log` örneği için tasarımın beklediği eşleşmeler:

| Gözlenen veri | Beklenen kural | Beklenen sonuç |
|---|---|---|
| Aynı kaynaktan 60 saniye içinde 2 `auth_failed` | `TELNET_BRUTE_FORCE` | 1 medium alarm |
| Önceki başarısız denemelerden sonra `admin` için `auth_success` | `DEFAULT_ACCOUNT_SUCCESS` | 1 high alarm |
| `simulated_download_command` ve `wget` komutu | `POST_LOGIN_DOWNLOAD_COMMAND` | 1 high alarm; transferin çalışmadığı kanıt alanında belirtilir |

Bu tablo tasarım beklentisidir; çalışan kod ve gerçek alarm çıktıları Gün 4 ve Gün 5'te üretilecektir.

## 7. Sınırlamalar ve değerlendirme notları

- Bu sürüm yalnızca laboratuvarın JSONL kimlik doğrulama loglarını analiz eder.
- Kaynak IP adresleri Docker ağına aittir ve yeniden oluşturma sırasında değişebilir; sabit IP varsayılmamalıdır.
- Loglarda parola bulunmadığından varsayılan parolanın kullanıldığı kesin olarak logdan çıkarılamaz.
- İki başarısız deneme eşiği küçük demo verisini yakalamak için seçilmiştir; yanlış pozitif olasılığı Gün 5'te test edilmelidir.
- PCAP v1 tarafından otomatik ayrıştırılmaz; Gün 2'nin ağ kanıtı olarak saklanır.
- Süreç telemetrisi toplanmadığı için süreç tabanlı tespit kapsam dışıdır.

## 8. Gün 4'e devredilen işler

Gün 4'te bu tasarım Python 3.10+ ile uygulanacaktır. Komut satırı girdisi, JSONL ayrıştırması, üç kural, JSON alarm çıktısı ve saldırı içeren/içermeyen örnekler üzerinde birim testleri geliştirilecektir.
