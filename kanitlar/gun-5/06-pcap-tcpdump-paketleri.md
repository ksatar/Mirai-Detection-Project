# Gün 5 – PCAP / tcpdump Çıktısı (Metin Kanıtı)

Kaynak komut:

```powershell
docker compose run --rm --no-deps packet-capture tcpdump -nn -r /captures/mirai-lab.pcap
```

PCAP dosyası `captures/mirai-lab.pcap` boyutu: **3.608 bayt**.

Terminal çıktısında aşağıdaki trafik doğrulanmıştır:

- Paket yakalama dosyası okunmuştur; link type `LINUX_SLL2` olarak raporlanmıştır.
- Kaynak IP: `172.23.0.3`
- Hedef IP ve port: `172.23.0.2:2323`
- TCP oturumlarında SYN, SYN/ACK, ACK, veri (PSH/ACK) ve kapanış (FIN/RST) paketleri görülmüştür.
- Paket zamanları `09:26:16`–`09:26:18` UTC aralığındadır ve `logs/auth.log` içindeki Gün 5 olay zamanlarıyla örtüşmektedir.

**Sonuç:** Yeni PCAP dosyasında Telnet simülatörüne yönelik TCP/2323 trafiği vardır. Ekrandaki `tcpdump` çıktısında iki yönlü paketler gözlemlenmiştir.
