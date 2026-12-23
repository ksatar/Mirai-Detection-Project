# Ek A – Olay Analiz Raporu

## 1. Künye

**Ad soyad ve öğrenci numarası:**  
Kağan SATAR  

**Seçilen olay, tarih ve etkilenen kurum:**  
Mirai Botnet – 21 Ekim 2016 Dyn Managed DNS saldırısı. Etkilenen kurum Dyn'dir.

**İlgili CVE / zafiyet:**  
Bu olay için tek bir CVE numarası bulunmamaktadır. Mirai, internete açık Telnet servisleri bulunan ve varsayılan kullanıcı adı/parolaları değiştirilmemiş IoT cihazlarından yararlanmıştır. ([Microsoft Security Intelligence – Mirai teknik açıklaması](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Backdoor%3ALinux%2FMirai.A))

## 2. Olay Zaman Çizelgesi

**İlk erişim nasıl sağlandı?**  
Mirai, IP adreslerini tarayarak TCP 23 ve 2323 portlarında Telnet servisi açık olan IoT cihazlarını belirledi. Ardından yaygın ve varsayılan kullanıcı adı/parola çiftlerini deneyerek cihazlara yetkisiz erişim sağlamaya çalıştı. ([Microsoft Security Intelligence – Mirai teknik açıklaması](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Backdoor%3ALinux%2FMirai.A))

**Saldırgan sistemde neler yaptı?**  
Başarılı giriş yapılan cihazlara Mirai bileşenleri yüklenerek cihazlar botnet'e dahil edildi. Bu cihazlar daha sonra komuta kontrol altyapısından aldıkları talimatlarla Dyn'in Managed DNS altyapısına yüksek hacimli TCP ve UDP trafiği göndererek DDoS saldırısına katıldı. ([Dyn – 21 Ekim 2016 saldırı analizi](https://postmortem.io/incidents/dyn--2016-10-21--managed-dns-ddos-mirai-attack/))

**Olay nasıl ve ne zaman fark edildi?**  
Dyn, 21 Ekim 2016'da yaklaşık 11:10 UTC'de Managed DNS altyapısında olağandışı trafik artışı gözlemleyerek saldırıyı fark etti. İlk saldırı dalgası yaklaşık 13:20 UTC'de kontrol altına alındı. İkinci dalga yaklaşık 15:50 UTC'de başladı ve 17:00 UTC'ye kadar büyük ölçüde kontrol altına alındı. ([Dyn – 21 Ekim 2016 saldırı analizi](https://postmortem.io/incidents/dyn--2016-10-21--managed-dns-ddos-mirai-attack/))

## 3. ATT&CK Haritası

**Taktik → Teknik (ID) → Bu olaydaki karşılığı:**

| Taktik | Teknik (ID) | Bu olaydaki karşılığı |
|---|---|---|
| Discovery | Network Service Discovery (T1046) | Mirai'nin internetteki cihazlarda açık Telnet servislerini bulmak için port taraması yapması. |
| Credential Access | Password Guessing (T1110.001) | Telnet erişimi için yaygın kullanıcı adı/parola çiftlerinin sistematik olarak denenmesi. |
| Initial Access | Default Accounts (T1078.001) | Fabrika çıkışı veya varsayılan hesap bilgilerinin değiştirilmediği IoT cihazlarına bu bilgilerle erişilmesi. |
| Impact | Direct Network Flood (T1498.001) | Botnet'e katılan cihazların Dyn'in DNS altyapısına yüksek hacimli ağ trafiği göndermesi. |

MITRE ATT&CK teknikleri: [T1046](https://attack.mitre.org/techniques/T1046/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078.001](https://attack.mitre.org/techniques/T1078/001/), [T1498.001](https://attack.mitre.org/techniques/T1498/001/).

## 4. Tespit Fırsatları

**Saldırgan hangi izleri bıraktı? (log, ağ, süreç)**

- Kısa süre içinde çok sayıda Telnet giriş denemesi.
- Varsayılan kullanıcı adı/parola çiftleriyle yapılan başarılı girişler.
- Başarılı girişten sonra görülen dosya indirme komutları ve ilgili süreçler.
- Cihazdan beklenmeyen dış ağ bağlantıları.

**Aracımız hangi izi hedefleyecek ve neden?**  
Aracımız; kısa sürede yoğunlaşan Telnet giriş denemelerini, varsayılan hesaplarla gerçekleşen başarılı girişleri ve başarılı giriş sonrasında görülen dosya indirme komutlarını hedefleyecektir. Bu izler, Mirai'nin IoT cihazlarını ele geçirip botnet'e dahil etme aşamalarını tespit etmeye yardımcı olur.

## Kaynakça

1. **Dyn.** “Dyn Analysis Summary of Friday October 21 Attack.” Dyn Blog, 2016. [Orijinal yazının arşivlenmiş bağlantısı](https://web.archive.org/web/20200625183317/https://dyn.com/blog/dyn-analysis-summary-of-friday-october-21-attack/). [İndekslenmiş olay analizi](https://postmortem.io/incidents/dyn--2016-10-21--managed-dns-ddos-mirai-attack/).
2. **Microsoft Security Intelligence.** “Backdoor:Linux/Mirai.A.” 19 Ekim 2016, 15 Eylül 2017'de güncellendi. [Teknik açıklama](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Backdoor%3ALinux%2FMirai.A).
3. **ThousandEyes.** “The DDoS Attack on Dyn’s DNS Infrastructure.” [Olay ve DNS altyapısı analizi](https://www.thousandeyes.com/blog/dyn-dns-ddos-attack).
4. **MITRE ATT&CK.** “Network Service Discovery (T1046).” [Teknik sayfası](https://attack.mitre.org/techniques/T1046/).
5. **MITRE ATT&CK.** “Password Guessing (T1110.001).” [Teknik sayfası](https://attack.mitre.org/techniques/T1110/001/).
6. **MITRE ATT&CK.** “Default Accounts (T1078.001).” [Teknik sayfası](https://attack.mitre.org/techniques/T1078/001/).
7. **MITRE ATT&CK.** “Direct Network Flood (T1498.001).” [Teknik sayfası](https://attack.mitre.org/techniques/T1498/001/).

*Erişim tarihi: 23 Aralık 2026.*
