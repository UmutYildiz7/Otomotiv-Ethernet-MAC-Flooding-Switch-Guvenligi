# Otomotiv Ethernet Ağlarında MAC Flooding ve Katman-2 Saldırılarının Analizi

## 1. Proje Hakkında

Bu proje, otomotiv Ethernet ağlarında MAC Flooding ve Katman-2 saldırılarının analizini, ağ trafiği üzerinden anormal davranış tespitini ve Cisco Packet Tracer ortamında Port Security mekanizmasının incelenmesini kapsamaktadır.

Çalışma iki temel bölümden oluşmaktadır:

1. **Veri seti analizi:** TOW-IDS veri seti kullanılarak ağ trafiğinin özellik tabanlı incelenmesi ve makine öğrenmesi modellerinin karşılaştırılması.
2. **Ağ güvenliği simülasyonu:** Cisco Packet Tracer ortamında Port Security mekanizmasının Protect, Restrict ve Shutdown modlarının incelenmesi.

> **Önemli:** Packet Tracer çalışması bir simülasyondur. Gerçek otomotiv Ethernet donanımı üzerinde fiziksel saldırı deneyi gerçekleştirildiği iddia edilmemektedir. Veri seti analizi ve Packet Tracer simülasyonu ayrı deney bileşenleridir.

## 2. Projenin Amaçları

- TOW-IDS veri setindeki ağ trafiğini incelemek.
- Paket kayıtlarını zaman pencerelerine ayırarak analiz etmek.
- MAC adresi çeşitliliği ve entropisinin anormal trafik tespitine katkısını değerlendirmek.
- Logistic Regression ve Random Forest modellerini karşılaştırmak.
- Cisco Packet Tracer üzerinde Port Security mekanizmasını test etmek.
- Elde edilen sonuçları deney ortamının sınırlarını dikkate alarak değerlendirmek.

## 3. Kullanılan Teknolojiler

| Teknoloji | Kullanım Amacı |
|---|---|
| Python | Veri analizi ve makine öğrenmesi |
| NumPy | Sayısal işlemler |
| Pandas | Veri işleme |
| Scikit-learn | Makine öğrenmesi modelleri ve değerlendirme |
| Matplotlib | Grafik ve görselleştirme |
| PCAP | Ağ paket kayıtları |
| Cisco Packet Tracer | Ağ topolojisi ve güvenlik simülasyonu |
| Microsoft Word | Makale ve rapor hazırlama |

## 4. Veri Seti Analizi

Çalışmada TOW-IDS veri seti kullanılmıştır.

Analiz sürecinde:
- PCAP paket kayıtları incelenmiştir.
- Paket zaman damgaları kronolojik sıraya göre düzenlenmiştir.
- Paketlerle ilişkili MAC adresleri ve etiketler aynı sıralama düzeninde korunmuştur.
- Ağ trafiği bir saniyelik zaman pencerelerine ayrılmıştır.
- Her pencere için trafik özellikleri hesaplanmıştır.

### 4.1. Kullanılan Özellikler

| Özellik | Açıklama |
|---|---|
| `packet_count` | Zaman penceresindeki paket sayısı |
| `unique_source_mac` | Benzersiz kaynak MAC adresi sayısı |
| `mac_entropy` | Kaynak MAC adresi dağılımının entropisi |
| `interarrival_mean_s` | Paketler arası sürelerin ortalaması |
| `interarrival_std_s` | Paketler arası sürelerin standart sapması |
| `interarrival_max_s` | Paketler arası en yüksek süre |

Yardımcı ve doğrulama amacıyla tutulan alanlar model girdisi olarak kullanılmamıştır.

### 4.2. Makine Öğrenmesi Modelleri

Çalışmada iki sınıflandırma modeli karşılaştırılmıştır:

**Logistic Regression**
- StandardScaler kullanılmıştır.
- `class_weight="balanced"` ayarlanmıştır.
- `max_iter=2000` kullanılmıştır.

**Random Forest**
- 300 karar ağacı kullanılmıştır.
- `class_weight="balanced_subsample"` ayarlanmıştır.
- `random_state=42` kullanılmıştır.

### 4.3. Özellik Grupları

| Grup | Özellikler |
|---|---|
| G1 | Paket sayısı |
| G2 | Paket sayısı + benzersiz kaynak MAC sayısı |
| G3 | G2 + MAC entropisi |
| G4 | G3 + zamansal özellikler |

### 4.4. Değerlendirme Metrikleri

- Precision
- Recall
- F1-score
- Average Precision
- Balanced Accuracy
- False Alarm Rate

### 4.5. Öne Çıkan Test Sonuçları

| Özellik Grubu | Model | Precision | Recall | F1-score |
|---|---|---:|---:|---:|
| G3 | Random Forest | 0.9893 | 0.9954 | 0.9923 |
| G4 | Random Forest | 0.9885 | 0.9954 | 0.9920 |
| G3 | Logistic Regression | 1.0000 | 0.9623 | 0.9808 |
| G4 | Logistic Regression | 1.0000 | 0.9608 | 0.9800 |

Sonuçlar, incelenen deney düzeninde MAC entropisi özelliğinin tespit performansına katkı sağlayabildiğini göstermektedir.

**Not:** Zaman penceresinde en az bir anormal paket bulunması durumunda pencere anormal olarak etiketlenmiştir. Bu yaklaşım pencere düzeyindeki sınıf dağılımını değiştirmiştir. Sonuçlar bu durum dikkate alınarak yorumlanmalıdır.

## 5. Cisco Packet Tracer Simülasyonu

Ağ güvenliği deneyleri Cisco Packet Tracer üzerinde gerçekleştirilmiştir.

Kullanılan simülasyon cihazı:
- Cisco Catalyst 2960-24TT-L
- IOS 15.0(2)SE4 simülasyon ortamı

Port Security kapsamında maksimum MAC adresi sayısı 1 olarak belirlenmiştir.

### 5.1. İncelenen Güvenlik Modları

**Protect**
- İhlal eden trafik engellenir.
- Port çalışır durumda kalır.

**Restrict**
- İhlal eden trafik engellenir.
- Güvenlik ihlali kayıtları ve sayaçları gözlemlenir.

**Shutdown**
- Güvenlik ihlali durumunda port kapatılır veya err-disabled duruma geçer.

Arayüz yeniden etkinleştirildikten sonra bağlantı ve ping testleri tekrar kontrol edilmiştir.

### 5.2. Kullanılan Switch Komutları

```text
show running-config
show port-security interface fa0/1
show logging
show mac address-table
show interfaces status
```

Bu komutlar cihaz yapılandırmasının, port güvenliği durumunun, log kayıtlarının ve MAC adres tablosunun incelenmesinde kullanılmıştır.

## 6. Deneysel Sınırlamalar

Çalışmanın sonuçları değerlendirilirken aşağıdaki sınırlamalar dikkate alınmalıdır:

- Packet Tracer deneyleri simülasyon ortamında gerçekleştirilmiştir.
- Gerçek otomotiv Ethernet donanımı üzerinde fiziksel saldırı testi yapılmamıştır.
- Gerçek araç ağı gecikmesi veya jitter ölçümü gerçekleştirilmiş gibi değerlendirme yapılmamalıdır.
- Paket ve etiket dosyalarının satır sayılarının eşit olması, tek başına anlamsal eşleşmeyi kanıtlamaz.
- Pencere etiketleme yöntemi sınıf dağılımını etkilemektedir.
- Sonuçlar farklı ağlara doğrudan genellenmemelidir.

## 7. Proje Klasör Yapısı

Önerilen teslim klasörleri:

```text
Proje/
│
├── README.md
│
├── 01_Makale_ve_Sunum/
│   ├── Guncellenmis_Makale_7_Sayfa.docx
│   ├── Guncellenmis_Makale_7_Sayfa.pdf
│   └── Makale_Sunumu_10_Slayt.pptx
│
├── 02_Veri_ve_Dogrulama/
│   ├── PCAP dosyalari/
│   ├── Etiket dosyalari/
│   └── Veri seti dogrulama raporu
│
├── 03_Analiz_Kodlari/
│   ├── asama4_olustur.py
│   ├── Analiz betikleri/
│   └── Bagimlilik listesi ve calistirma yonergesi
│
├── 04_Deney_Sonuclari/
│   ├── Asama5_Analiz_Raporu.docx
│   ├── Asama5_Sonuclar.csv
│   ├── Grafikler/
│   └── Tekrar bazli olcumler/
│
├── 05_Packet_Tracer/
│   ├── siberproje.pkt
│   └── Ekran goruntuleri/
│
├── 06_Kaynakca_Dogrulama/
│   └── Kaynakca_Dogrulama_Listesi.docx
│
└── 07_Feedback_Yanitlari/
    └── Geri_Bildirim_Yanitlari.docx
```

**Not:** Bu yapı önerilen klasör düzenidir. Listelenen dosyaların tamamının mevcut olduğu anlamına gelmez. Henüz oluşturulmamış dosyalar teslim öncesinde hazırlanmalıdır.

## 8. Kurulum ve Çalıştırma

Analiz kodlarının çalıştırılabilmesi için Python ortamı hazırlanmalı ve kodların kullandığı kütüphaneler kurulmalıdır.

Kullanılacak paketler, gerçek analiz kodlarındaki import ifadeleri ve kullanılan sürümler kontrol edilerek bağımlılık listesine eklenmelidir.

Genel çalıştırma komutu:

```bash
python betik_adi.py
```

`betik_adi.py` yerine çalıştırılacak gerçek Python dosyasının adı yazılmalıdır.

Çalıştırmadan önce:
1. PCAP dosyalarının doğru klasörde olduğunu kontrol edin.
2. Etiket dosyalarının doğru konumda olduğunu kontrol edin.
3. Python paketlerinin kurulu olduğunu doğrulayın.
4. Kod içerisindeki dosya yollarını kontrol edin.
5. Oluşturulan CSV, rapor ve grafik dosyalarını inceleyin.

## 9. Teslim Öncesi Kontrol Listesi

- [ ] Güncellenmiş makale DOCX formatında mevcut.
- [ ] Güncellenmiş makale PDF formatında mevcut.
- [ ] PowerPoint sunumu mevcut.
- [ ] Veri seti kaynağı belgelenmiş.
- [ ] Paket–etiket doğrulama raporu eklenmiş.
- [ ] Analiz kodları eklenmiş.
- [ ] Bağımlılık listesi hazırlanmış.
- [ ] Çalıştırma yönergesi hazırlanmış.
- [ ] Ham ölçümler ve tekrar bazlı CSV sonuçları eklenmiş.
- [ ] Grafikler gerçek analiz çıktılarından oluşturulmuş.
- [ ] Packet Tracer proje dosyası ve ekran görüntüleri eklenmiş.
- [ ] Kaynakça doğrulama listesi hazırlanmış.
- [ ] Öğretim elemanı geri bildirimlerine verilen yanıtlar eklenmiş.
- [ ] Teslim ZIP dosyası açılarak kontrol edilmiş.

## 10. Bilimsel Dürüstlük

Bu projede yalnızca gerçekten gerçekleştirilen deneyler ve elde edilen sonuçlar raporlanmalıdır.

Simülasyon sonuçları gerçek donanım deneyi olarak sunulmamalıdır. Eksik ölçümler tamamlanmış gibi gösterilmemelidir. Kaynakça kayıtları makale içindeki atıflarla karşılaştırılarak doğrulanmalıdır.

---

**Proje:** Otomotiv Ethernet Ağlarında MAC Flooding ve Katman-2 Saldırılarının Analizi

**README sürümü:** 1.0

Bu dosya proje kapsamını ve teslim düzenini açıklar; klasörlerdeki tüm dosyaların varlığını veya tüm teslim maddelerinin tamamlandığını tek başına doğrulamaz.
