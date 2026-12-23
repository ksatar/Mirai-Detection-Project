# Gün 2 – Mirai saldırı simülasyonu adımları

> Bu çalışma yalnızca Docker Compose tarafından oluşturulan `internal: true` ağında çalışır. Gerçek Mirai kodu kullanılmaz. Hedefte hiçbir komut çalıştırılmaz ve hiçbir dosya indirilmez.

## Kurulum

PowerShell'de bu klasöre geçin ve aşağıdaki komutları sırayla çalıştırın:

```powershell
docker compose config
docker compose up --build -d
docker compose ps
```

## Simülasyonu bir kez çalıştırma

```powershell
docker compose exec attacker-sim python /lab/simulate.py
```

Simülatör, yalnızca `iot-target` isimli Docker servisine üç sabit deneme gönderir. İki başarısız girişin ardından laboratuvar için tanımlı `admin/admin` demo kimlik bilgisiyle başarılı giriş yapar ve hedefe yalnızca `wget ...firmware.invalid...` biçiminde bir komut metni yollar. Hedef bu metni loglar; komutu çalıştırmaz ve ağa istek göndermez.

## Ham logları kontrol etme

```powershell
Get-Content .\logs\auth.log
```

Beklenen olaylar: `auth_failed`, `auth_success`, `simulated_download_command`.

## PCAP kaydını tamamlama

Simülasyon tamamlandıktan sonra paket yakalama servisini durdurun:

```powershell
docker compose stop packet-capture
```

Ardından PCAP dosyasının oluştuğunu kontrol edin:

```powershell
Get-Item .\captures\mirai-lab.pcap
```

## Son kontrol

```powershell
docker compose ps
```

PCAP kaydı bittikten sonra lab'ı kapatmak için:

```powershell
docker compose down
```

## Kanıt olarak saklanacak çıktılar

- `docker-compose.yml`
- `SALDIRI-ADIMLARI.md`
- `logs/auth.log`
- `captures/mirai-lab.pcap`
