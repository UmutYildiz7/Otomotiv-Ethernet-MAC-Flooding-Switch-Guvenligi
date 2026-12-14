# PCAP–CSV Doğrulama Raporu

## Amaç
Bu rapor, TOW-IDS test PCAP dosyası ile `y_test.csv` etiket dosyasının yapısal tutarlılığını, kayıt sayısını, etiket dağılımını ve temel zaman damgası kontrollerini belgeler.

## İncelenen dosyalar
- `Automotive_Ethernet_with_Attack_original_10_17_20_04_test.pcap`
- `y_test.csv`

## Doğrulama sonuçları
| Kontrol | Sonuç |
|---|---:|
| PCAP paket sayısı | 791,611 |
| CSV veri satırı | 791,611 |
| Paket sayısı = etiket satırı | Evet |
| CSV paket ID dizisi | 1–791,611, kesintisiz: Evet |
| PCAP link-layer türü | 1 (Ethernet) |
| PCAP zaman damgaları monotonik | Evet |
| PCAP zaman aralığı | 396.628645897 saniye |

## Sınıf dağılımı
| sinif   |   paket_sayisi |   oran_yuzde |
|:--------|---------------:|-------------:|
| Normal  |         660777 |      83.4724 |
| C_D     |          41203 |       5.2050 |
| C_R     |          29847 |       3.7704 |
| P_I     |          26013 |       3.2861 |
| F_I     |          16962 |       2.1427 |
| M_F     |          16809 |       2.1234 |

## Önemli metodolojik sınır
Paket sayısı ve sıra numarası kontrolleri, PCAP kayıtları ile CSV satırlarının bire bir indekslenebilir olduğunu gösterir. Ancak yalnızca bu kontroller, her etiketin ilgili paketin içeriğine anlamsal olarak doğru atandığını bağımsız biçimde kanıtlamaz. Bu nedenle raporda sonuç “yapısal sıra/satır tutarlılığı” olarak adlandırılmıştır; “etiketlerin paket içeriğine göre bağımsız doğrulanması” iddiası yapılmamıştır.

## CSV biçimiyle ilgili kod düzeltmesi
`y_test.csv` dosyasının ilk satırı başlık değil, `1,Normal,Normal` biçimindeki ilk veri kaydıdır. Bu nedenle CSV `header=None` ile okunmalı ve sütun adları sonradan atanmalıdır. Varsayılan `header=0` kullanımı ilk gerçek kaydı başlık gibi yorumlayarak satır kaybına ve yanlış sütun adlarına neden olur.

## Tekrar üretilebilirlik
`04_Dogrulama_Kodu.py` aynı PCAP ve CSV dosyaları üzerinde yeniden çalıştırıldığında kontrol tablolarını, sınıf dağılımını, ham paket analiz CSV'sini ve SHA-256 özetlerini üretir.
