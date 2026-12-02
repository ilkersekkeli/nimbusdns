# İstemci Sorguları (Windows AD DNS → NimbusDNS)

İstemciler AD DNS'i (ör. `192.0.2.2`) kullanıp AD DNS dış sorguları NimbusDNS'e
yönlendirdiğinde, NimbusDNS'in kendi sorgu günlüğü yalnızca AD DNS'in adresini
görür. Bu özellik, AD DNS'in kendi günlüğünden gerçek istemci IP'lerini okuyup
NimbusDNS panelinde ayrı bir **İstemci Sorguları** sekmesinde gösterir.

> Bu belgedeki `192.0.2.x` adresleri örnektir (RFC 5737). Komutlarda kendi
> AD DNS ve NimbusDNS adreslerinizi kullanın.

```
İstemci 192.0.2.54 ──DNS──▶ AD DNS 192.0.2.2 ──yönlendirme──▶ NimbusDNS 192.0.2.56
                                │                                  ▲
                   Analytical günlüğü (Event 257)                   │ HTTPS 8443
                                └──▶ NimbusDnsCollector.ps1 ────────┘ (ayrı erişim anahtarı)
```

- Toplanan alanlar: `Destination` (istemci IP), `QNAME`, `QTYPE` ve olay kaydının
  `TimeCreated` zamanı. Alanlar yerelleştirilmiş mesaj metninden değil, olay XML'inden okunur.
- AD DNS önbellekten yanıt verse de Event 257 yazılır, bu yüzden önbellekten gelen yanıtlar da görünür.
- Kayıtlar NimbusDNS'in `queries` tablosundan ayrı bir `client_queries` tablosunda tutulur.
  Sorgu günlüğü, istatistikler ve reklam engelleme değişmez. İstemci kayıtlarına, alan adı ve
  zaman benzerliğine dayanarak `Blocked` sonucu **atanmaz**.
- **Durum** sütunu yalnızca DNS sunucusunun istemciye verdiği cevaptan okunur (`RCODE`, `Zone`,
  A/AAAA için `PacketData`): RCODE 3 → *Bulunamadı*, diğer hata kodları → *Hata*, cevaptaki
  tüm A/AAAA kayıtları `0.0.0.0` / `::` → *Engellendi* (NimbusDNS'in NULL modunda engellediği ad,
  DC üzerinden istemciye döner), AD'nin kendi bölgesinden cevap → *Yerel bölge*, gerisi →
  *Cevaplandı*. Eski toplayıcıdan gelen kayıtlarda durum boştur (—).
- DNS sunucusunun kendi sorguları (`::1`, `127.x`; ör. DC üzerindeki Fortinet FSSO ajanının
  ters sorguları) gerçek istemci olmadığı için kaydedilmez.
- Saklama süresi, mevcut `dns.query-retention` ayarıyla aynıdır (varsayılan 30 gün).

## Neler değişti

| Bileşen | Değişiklik |
|---|---|
| SQLite | Migration v5: `client_queries` tablosu (yalnızca ekleme; mevcut tablolara dokunmaz) |
| API | `POST /api/ingest/client-queries` (Bearer anahtar, `NIMBUS_INGEST_KEY`) ve `GET /api/client-queries` (panel oturumu) |
| Web sunucusu | `NNNNos` portları artık gerçekten HTTPS sunar (`tls-cert` ve `tls-key` ayarlanmışsa) |
| Panel | Monitor altında **İstemci Sorguları** sekmesi: istemci IP'si (tam IP ya da önek) ve alan adı filtresi |
| Windows | `collector/windows/`: toplayıcı, kurulum ve kaldırma betikleri, testler |

---

## 0. Önce test ortamı

Canlı sisteme dokunmadan önce her şeyi bir test düzeninde deneyin:

- **Test NimbusDNS:** Aynı Coolify sunucusunda ikinci bir kaynak olarak çalışabilir. Canlı
  kopyayla çakışmaması için farklı DNS ve web portları, ayrı bir volume ve kapalı DHCP kullanın:
  `NIMBUS_dns_port=5353`, `NIMBUS_webserver_port=8081o,8444os`, volume `nimbusdns-test-data`,
  `NIMBUS_dhcp_enabled=false`. İsterseniz ayrı bir VM de kullanabilirsiniz.
- **Test DNS sunucusu:** DNS rolü kurulu bir test Windows Server. Dış sorguları test NimbusDNS'e
  yönlendirsin (`Add-DnsServerForwarder -IPAddress <test-ip>`; 5353 portu kullanılıyorsa test
  NimbusDNS'i 53'e alın ya da test sunucusunu ayrı VM'de çalıştırın). Analytical günlüğünü açmak
  da bir değişiklik sayılır, bu yüzden önce burada deneyin, canlı DC'de değil.
- Kabul testleri (bölüm 4) geçtikten sonra aynı adımları canlıya uygulayın.

---

## 1. NimbusDNS imajı (GitHub → GHCR)

Fork'taki `.github/workflows/fork-image.yml`, `feature/client-queries` dalına her push'ta:
1. `cargo test --workspace` ve `cargo clippy -D warnings` çalıştırır,
2. testler geçerse `ghcr.io/ilkersekkeli/nimbusdns:0.6.2-<kısa-sha>` imajını yayınlar
   (linux/amd64).

GitHub'da **Actions** sekmesinde iş akışlarını bir kez etkinleştirmeniz gerekebilir (fork'larda
varsayılan olarak kapalıdır). GHCR paketi varsayılan olarak **özeldir**. İki seçenek var:
paketi *Package settings → Change visibility → Public* ile herkese açın ya da Coolify
sunucusunda `docker login ghcr.io` ile `read:packages` yetkili bir token tanımlayın.

Coolify'da her zaman **sha'lı etiketi** kullanın (`0.6.2-abc1234`). Böylece hangi sürümün
çalıştığı ve geri dönüş noktası nettir.

## 2. Coolify'da deploy (önce test kaynağında)

Aşağıdaki komutlar Coolify sunucusunda (SSH ile) çalıştırılır.

### 2.1 Yedek

NimbusDNS'in verisi (`/var/lib/nimbusdns`: `nimbus.db`, `gravity.db` ve WAL dosyaları) bir
Docker volume'dadır. Önce adını bulun:

```bash
docker ps --format '{{.Names}}\t{{.Image}}' | grep -i nimbus
docker inspect <konteyner> --format '{{range .Mounts}}{{.Name}} -> {{.Destination}}{{"\n"}}{{end}}'
```

Tutarlı bir yedek için konteyneri kısa süreliğine durdurun. Bu sırada AD DNS dış adları
çözemez, bu yüzden bir bakım penceresi seçin:

```bash
docker stop <konteyner>
docker run --rm -v <volume-adı>:/data:ro -v /root/nimbus-yedek:/backup alpine \
  tar czf /backup/nimbusdns-data-$(date +%F-%H%M).tgz -C /data .
docker start <konteyner>
```

### 2.2 Erişim anahtarı ve sertifika

```bash
# 64 karakterlik ingest anahtarı (en az 32 karakter gerekir)
openssl rand -hex 32

# Kendinden imzalı sertifika (IP SAN ile). AD CS'ten alınmış bir sertifika da olur.
sudo mkdir -p /etc/nimbusdns/tls
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -subj "/CN=192.0.2.56" -addext "subjectAltName=IP:192.0.2.56" \
  -keyout /etc/nimbusdns/tls/nimbus.key -out /etc/nimbusdns/tls/nimbus.crt
sudo chmod 600 /etc/nimbusdns/tls/nimbus.key

# Toplayıcıya verilecek parmak izi (SHA-1, iki nokta üst üste olmadan)
openssl x509 -in /etc/nimbusdns/tls/nimbus.crt -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :
```

### 2.3 Coolify kaynağı

Docker Compose kaynağında yalnızca şunları değiştirin. **Volume adını kesinlikle değiştirmeyin**,
yoksa NimbusDNS boş bir veritabanıyla açılır.

```yaml
services:
  nimbusdns:
    image: ghcr.io/ilkersekkeli/nimbusdns:0.6.2-abc1234   # önceki: ismkdc/nimbusdns:0.6.2
    environment:
      NIMBUS_INGEST_KEY: ${NIMBUS_INGEST_KEY}             # Coolify'da "secret" env olarak tanımlayın
      NIMBUS_webserver_port: "80o,8443os"                 # 80 yerine panelin şu anki portunu yazın
      NIMBUS_webserver_tls_cert: /etc/nimbusdns/tls/nimbus.crt
      NIMBUS_webserver_tls_key: /etc/nimbusdns/tls/nimbus.key
    volumes:
      - /etc/nimbusdns/nimbus.toml:/etc/nimbusdns/nimbus.toml
      - /etc/nimbusdns/tls:/etc/nimbusdns/tls:ro
      - nimbusdns-data:/var/lib/nimbusdns                 # aynı volume
```

Mevcut `network_mode: host`, `cap_add`, DNS ve DHCP ayarları olduğu gibi kalır. DHCP kapalıysa
kapalı kalır. Kaynak "Docker Image" tipindeyse aynı değerleri Coolify arayüzündeki image,
environment ve storage alanlarına girin. Sonra **Redeploy** edin.

Notlar:
- Panelde bir ayar kaydedildiğinde NimbusDNS `nimbus.toml`'u yeniden yazar. Port ve sertifika
  yolları dosyaya da geçebilir; bu zararsızdır. Ingest anahtarı ise yalnızca ortam değişkeninde
  durur, dosyaya ya da `/api/config`'e yazılmaz.
- 8443 portunu yalnızca DNS sunucusuna açın (ör. `ufw allow from 192.0.2.2 to any port 8443 proto tcp`).

### 2.4 Doğrulama

```bash
curl -k https://192.0.2.56:8443/api/health                                   # healthy
curl -k -o /dev/null -w '%{http_code}\n' -X POST https://192.0.2.56:8443/api/ingest/client-queries \
  -H 'Authorization: Bearer yanlis-anahtar' -d '{"events":[]}'               # 401
curl -k -X POST https://192.0.2.56:8443/api/ingest/client-queries \
  -H "Authorization: Bearer $NIMBUS_INGEST_KEY" -d '{"events":[]}'           # 200, inserted 0
docker logs <konteyner> 2>&1 | grep -E 'migration v5|HTTPS API|ingest enabled'
```

### 2.5 Önceki imaja dönüş (SQLite verisine dokunmadan)

1. Coolify'da image'ı `ismkdc/nimbusdns:0.6.2` yapın. Volume'a dokunmayın.
2. İsterseniz `NIMBUS_INGEST_KEY` ve `NIMBUS_webserver_tls_*` değişkenlerini kaldırın. 0.6.2
   bunları zaten tanımaz ve yok sayar.
3. **Redeploy** edin.

Bu neden güvenli: migration v5 yalnızca yeni bir tablo ekler ve `schema_version`'a 5 yazar.
0.6.2 yalnızca `sürüm < 1…4` koşullarını kontrol eder, 5'i görünce hiçbir şey yapmaz ve
`client_queries` tablosunu kullanmaz. Sorgu günlüğü, oturumlar ve engelleme listeleri aynı
kalır. Yeni sürüme tekrar geçtiğinizde birikmiş istemci kayıtları da yerinde durur. Yedekten
dönüş (`tar xzf` ile volume'a geri açma) yalnızca bir veri bozulması olursa gerekir.

---

## 3. Windows DNS sunucusu (önce test sunucusunda)

Gereksinimler: DNS Server rolü (Windows Server 2016 ve sonrası; 2012 R2'de KB2956577 gerekir),
Windows PowerShell 5.1 ve yönetici yetkisi.

### 3.0 Panelden kurulum (önerilen)

1. Paneli **HTTPS** ile açın: `https://<NimbusDNS-IP>:8443`. Tarayıcı kendinden imzalı
   sertifika için uyarı verir. Uyarıdaki parmak izi, Coolify hazırlık betiğinin yazdığıyla
   aynıysa devam edin. Bu adres ayrı bir site sayıldığı için panele yeniden giriş yaparsınız.
2. **İstemci Sorguları → Toplayıcıyı kur**. Panel tek satırlık bir komut gösterir.
   **Komutu kopyala** ile alın.
3. DNS sunucusunda PowerShell'i **Yönetici olarak** açın ve komutu yapıştırın. Anahtar sorulmaz.

Güvenlik önlemleri:
- **Anahtar gösterilmez.** Komutta yalnızca **tek kullanımlık, 10 dakika geçerli** bir eşleştirme
  kodu bulunur. Kurulum bu kodu HTTPS üzerinden anahtarla değiştirir, kod kullanıldığı anda
  geçersiz olur.
- **Sertifika doğrulanır.** Komut, sunucu sertifikasının SHA-256 parmak izini içerir. Sunucu
  başka bir sertifika sunarsa kurulum durur.
- **Betik sabittir.** İndirilen betik, NimbusDNS imajının derlendiği **commit'e** sabitlenmiştir;
  daldaki sonraki değişiklikler indirilmez.
- **Koşullar.** Komut yalnızca **panel şifresi tanımlıysa** ve panel **HTTPS ile açılmışsa**
  gösterilir. Düz HTTP'de (8181) eşleştirme uç noktası da reddeder.
- **Anahtarın kaynağı.** `NIMBUS_INGEST_KEY` tanımlı değilse NimbusDNS anahtarı ilk kurulumda
  kendisi üretir ve veri volume'unda (`/var/lib/nimbusdns/ingest.key`) saklar. Tanımlıysa onu
  kullanır.
- **Anahtarı yenile** düğmesi eski anahtarı geçersiz kılar. Kurulu toplayıcılar yeni komutla
  tekrar kurulana kadar bekler; kayıtları kaybolmaz.
- **Hız sınırı.** Ingest dakikada 120.000 olayla sınırlıdır. Aşılırsa toplayıcı `429` alır,
  yer imini korur ve sonra tekrar dener.

### 3.0.1 Tek komutla kurulum (panel olmadan)

DNS sunucusunda PowerShell'i **Yönetici olarak** açın ve NimbusDNS'in IP'siyle çalıştırın:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ilkersekkeli/nimbusdns/feature/client-queries/collector/windows/kur.ps1))) -Server 192.0.2.56
```

Betik sertifika parmak izini ilk bağlantıda okuyup gösterir (Coolify hazırlık betiğinin
yazdığıyla karşılaştırın) ve anahtarı sorar.

Kaldırmak için aynı komutun sonuna `-Kaldir` ekleyin (`-Server` gerekmez).

Aşağıdaki 3.1–3.2 adımları aynı işi elle yapmak içindir.

### 3.1 Dosyalar

`collector\windows` klasörünü sunucuya kopyalayın (ör. `C:\Temp\nimbus-collector`) ve indirme
işaretini kaldırın:

```powershell
Get-ChildItem C:\Temp\nimbus-collector -Recurse | Unblock-File
```

### 3.2 Kurulum

Önce neyin değişeceğini görün, sonra kurun. Anahtar gizli olarak sorulur:

```powershell
cd C:\Temp\nimbus-collector
.\Install-NimbusDnsCollector.ps1 -ServerUrl https://192.0.2.56:8443 -CertificateThumbprint '<parmak izi>' -WhatIf
.\Install-NimbusDnsCollector.ps1 -ServerUrl https://192.0.2.56:8443 -CertificateThumbprint '<parmak izi>'
```

Kurulum betiği:
- `Microsoft-Windows-DNSServer/Analytical` günlüğünü 1 GB üst sınırla açar (`-AnalyticalLogMaxSizeMB`).
- `C:\ProgramData\NimbusDnsCollector` klasörünü yalnızca SYSTEM ve Administrators okuyabilecek
  şekilde oluşturur. Bu klasörde `config.json`, `apikey.txt`, `state.json` (yer imi) ve
  `collector.log` bulunur.
- Bağlantıyı boş bir istekle test eder. Adres, sertifika ya da anahtar yanlışsa kurulum burada durur.
- SYSTEM olarak açılışta başlayan ve durursa 1 dakikada yeniden başlatılan
  `NimbusDNS Client Query Collector` zamanlanmış görevini oluşturur.

Analytical günlüğünü elle açmak isterseniz:

```powershell
wevtutil sl "Microsoft-Windows-DNSServer/Analytical" /e:false
wevtutil sl "Microsoft-Windows-DNSServer/Analytical" /ms:1073741824
wevtutil sl "Microsoft-Windows-DNSServer/Analytical" /e:true /q:true
```

(Event Viewer'da: *View → Show Analytic and Debug Logs → Applications and Services Logs →
Microsoft → Windows → DNS-Server → Analytical → Enable Log*.)

### 3.3 İzleme

```powershell
Get-ScheduledTask -TaskName 'NimbusDNS Client Query Collector' | Get-ScheduledTaskInfo
Get-Content C:\ProgramData\NimbusDnsCollector\collector.log -Tail 20
Get-Content C:\ProgramData\NimbusDnsCollector\state.json
& 'C:\Program Files\NimbusDnsCollector\NimbusDnsCollector.ps1' -TestConnection
```

### 3.4 Durdurma, başlatma ve kaldırma

```powershell
Stop-ScheduledTask    -TaskName 'NimbusDNS Client Query Collector'   # durdur (yer imi korunur)
Disable-ScheduledTask -TaskName 'NimbusDNS Client Query Collector'   # açılışta başlamasın
Enable-ScheduledTask  -TaskName 'NimbusDNS Client Query Collector'
Start-ScheduledTask   -TaskName 'NimbusDNS Client Query Collector'   # kaldığı yerden devam eder

.\Uninstall-NimbusDnsCollector.ps1                          # görevi ve programı kaldırır; veri ve günlük ayarı kalır
.\Uninstall-NimbusDnsCollector.ps1 -DisableAnalyticalLog    # Analytical günlüğünü de kapatır
.\Uninstall-NimbusDnsCollector.ps1 -RemoveData              # anahtar, yer imi ve günlüğü de siler
```

Yalnızca Analytical günlüğünü kapatmak için:
`wevtutil sl "Microsoft-Windows-DNSServer/Analytical" /e:false`

### 3.5 Davranış ayrıntıları

- **Anlık görüntü (snapshot):** Windows, Analytical günlüğünün açıkken okunmasına izin vermez
  ("cannot be performed over an enabled direct channel"). Bu yüzden toplayıcı her
  `SnapshotSeconds` (varsayılan 15 sn) sürede bir şunları yapar: günlüğü kapatır, `.etl` dosyasını
  `C:\ProgramData\NimbusDnsCollector\spool` altına kopyalar, günlüğü temizler ve yeniden açar.
  Günlük yalnızca kopyalama sırasında, saniyenin bir kısmı kadar kapalı kalır. Bu kısa aralıkta
  yanıtlanan sorgular kaydedilmez. Günlük her seferinde temizlendiği için dolmaz.
- **Gönderim ve ilerleme:** Kopyalar en eskisinden başlanarak toplu halde gönderilir. Kabul edilen
  her topludan sonra ilerleme (`state.json`: dosya + konum) kaydedilir. Bir kopya, olaylarının
  tamamı kabul edilince silinir. Bağlantı koptuğunda kopyalar diskte bekler (en çok `MaxSpoolMB`,
  varsayılan 1 GB) ve gönderim artan aralıklarla (en çok 5 dakika) tekrar denenir.
- **Çift kayıt yok:** Her olayın kimliği `Bilgisayar|kopya-adı|sıra|TimeCreated` biçimindedir.
  Gönderimden sonra ama ilerleme yazılmadan çökme olursa aynı olaylar tekrar gider, NimbusDNS bu
  kimlikleri `UNIQUE` kısıtıyla atlar.
- DC'nin kendi sorguları da (`Destination` = DC'nin IP'si ya da 127.0.0.1) listede görünür.
  Panelde istemci filtresiyle ayıklanabilir.

---

## 4. Kabul testleri (test ortamında)

| # | Ölçüt | Nasıl |
|---|---|---|
| 1 | İki cihaz aynı adı sorgular → iki ayrı IP | İki istemcide `nslookup www.mynet.com <test-DNS>`. Panel → İstemci Sorguları → alan adı `mynet` filtresinde iki farklı IP görünmeli. |
| 2 | Önbellekten yanıtta da görünür | Aynı istemcide TTL dolmadan tekrar `nslookup www.mynet.com`. İkinci satır da görünmeli. NimbusDNS'in kendi sorgu günlüğünde ikinci sorgu **görünmez**, çünkü AD DNS önbellekten yanıtladı. |
| 3 | Yeniden başlatmada çift kayıt yok | Kayıt sayısını not edin. `Restart-Computer` ya da `Stop-ScheduledTask` + `Start-ScheduledTask` ile yeniden başlatın. Yeni sorgu yoksa sayı aynı kalmalı. `state.json` geri alınarak bilinçli bir tekrar gönderim yapılırsa `collector.log`'da "Sent" görünür ama panelde sayı artmaz. |
| 4 | Geçersiz anahtarla gönderilemez | Bölüm 2.4'teki `curl` → `401`. `apikey.txt`'i bozup görevi yeniden başlatın: günlükte `HTTP 401` görünür, yer imi ilerlemez, anahtar düzeltilince gönderim kaldığı yerden devam eder. |
| 5 | Sorgu günlüğü ve reklam engelleme çalışır | `nslookup doubleclick.net <test-DNS>` → `0.0.0.0`. NimbusDNS Query log'da AD DNS'in IP'siyle `Blocked` satırı görünür. Overview istatistikleri istemci kayıtlarından etkilenmez. |

---

## 5. Ne nerede doğrulandı

**Bu depoda test verisiyle yapılanlar:**
- PowerShell toplayıcısı (Pester, 15 test): Event 257 XML'inden alanların okunması, 9 haneli
  `SystemTime`, Türkçe mesaj metninin yok sayılması, 256 olayının atlanması, IPv6 ve `ip:port`
  biçimleri, yer iminin yalnızca başarıda ilerlemesi, yeniden başlatmada kaldığı yerden devam,
  temizlenmiş günlüğün algılanması. Uçtan uca HTTPS testleri NimbusDNS sözleşmesini taklit eden
  yerel bir sahte sunucuya karşı çalıştırıldı: yanlış anahtar → 401, yanlış sertifika parmak izi →
  bağlantı reddi, iki cihaz → iki IP, tekrar gönderimde çift kayıt yok, kesinti sonrası teslim.
- Panel sekmesi sahte API verisiyle masaüstü ve telefon genişliğinde görsel olarak kontrol edildi.
- Rust birim ve HTTP testleri (`client_queries`, `ingest`, `client_query_api_tests`, migration v5)
  yazıldı. Bunlar GitHub Actions'ta (`fork-image.yml`) `cargo test` ve `clippy` ile çalışır.

**Sahada doğrulanması gerekenler:**
- Gerçek Event 257 XML'inin `EventData` içinde `Destination`, `QNAME` ve `QTYPE` adlarını taşıdığı.
  Testlerdeki XML, Microsoft'un alan listesine göre kurgulandı, gerçek bir sunucudan alınmadı. Şununla
  kontrol edin ve çıktıyı `tests\fixtures` altına ekleyip `Invoke-Pester`'ı yeniden çalıştırın:
  `Get-WinEvent -LogName 'Microsoft-Windows-DNSServer/Analytical' -Oldest -MaxEvents 3 -FilterXPath '*[System[EventID=257]]' | % { $_.ToXml() }`
- ~~Analytical günlüğünün açıkken okunabildiği~~: sahada **okunamadığı** görüldü; toplayıcı
  anlık görüntü yöntemine geçirildi. Kopyalanan `.etl` dosyasının `Get-WinEvent -Path` ile
  okunduğu ve `wevtutil sl/cl` döngüsünün beklendiği gibi çalıştığı sahada doğrulanmalı.
- Önbellekten verilen yanıtların gerçekten Event 257 olarak yazıldığı (kabul testi 2).
- Yoğun saatlerde Analytical günlüğünün DNS sunucusuna yükü ve 1 GB'ın ne kadar sürede dolduğu.
- Coolify kaynak tipi (Compose ya da Image), volume adı, panel portu, 8443 için güvenlik duvarı
  kuralı ve GHCR paket erişimi.
- HTTPS dinleyicisinin gerçek sertifikayla çalışması (bölüm 2.4).
