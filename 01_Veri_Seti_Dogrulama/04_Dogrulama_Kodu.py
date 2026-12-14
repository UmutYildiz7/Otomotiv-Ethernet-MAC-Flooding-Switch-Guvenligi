#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TOW-IDS test PCAP + y_test.csv doğrulama ve zaman/burst analizi.
Kullanım:
  python 04_Dogrulama_ve_Analiz_Kodu.py --pcap <test.pcap> --labels <y_test.csv> --out <cikti_klasoru>
Gereksinimler: Python 3.9+, numpy, pandas, matplotlib.
CSV başlıksızdır; ilk satır veri kaydıdır.
"""
import argparse, struct, hashlib, json
from pathlib import Path
from collections import Counter
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

def sha256(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()

def read_pcap(path):
    timestamps=[]; source_macs=[]
    with open(path,"rb") as f:
        gh=f.read(24)
        if len(gh)!=24: raise ValueError("PCAP global header eksik.")
        magic=gh[:4]
        formats={
            bytes.fromhex("4d3cb2a1"):("<",1e9),
            bytes.fromhex("d4c3b2a1"):("<",1e6),
            bytes.fromhex("a1b23c4d"):(">",1e9),
            bytes.fromhex("a1b2c3d4"):(">",1e6),
        }
        if magic not in formats: raise ValueError(f"Desteklenmeyen PCAP magic: {magic.hex()}")
        endian, divisor=formats[magic]
        linktype=struct.unpack(endian+"I",gh[20:24])[0]
        while True:
            hdr=f.read(16)
            if not hdr: break
            if len(hdr)!=16: raise ValueError("Kesik paket başlığı.")
            sec, frac, caplen, origlen=struct.unpack(endian+"IIII",hdr)
            pkt=f.read(caplen)
            if len(pkt)!=caplen: raise ValueError("Kesik paket verisi.")
            timestamps.append(sec+frac/divisor)
            source_macs.append(pkt[6:12].hex(":") if linktype==1 and len(pkt)>=12 else "")
    return np.asarray(timestamps,dtype=np.float64), source_macs, linktype, magic.hex()

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--pcap",required=True); ap.add_argument("--labels",required=True); ap.add_argument("--out",required=True)
    args=ap.parse_args()
    out=Path(args.out); out.mkdir(parents=True,exist_ok=True)
    labels=pd.read_csv(args.labels,header=None,names=["packet_id","binary_label","attack_label"])
    if labels.shape[1]!=3: raise ValueError("Etiket CSV'sinde 3 sütun bekleniyordu.")
    ts,src,linktype,magic=read_pcap(args.pcap)
    if len(ts)!=len(labels): raise ValueError(f"PCAP/CSV kayıt sayısı eşleşmiyor: {len(ts)} / {len(labels)}")
    ids=labels.packet_id.to_numpy()
    seq_ok=np.array_equal(ids,np.arange(1,len(ids)+1))
    if not seq_ok: raise ValueError("packet_id değerleri 1..N kesintisiz değil.")
    if not np.all(np.diff(ts)>=0): raise ValueError("PCAP zaman damgaları monotonik değil.")
    mask=labels.attack_label.eq("M_F").to_numpy()
    idx=np.flatnonzero(mask); mf_ts=ts[mask]; mf_src=np.asarray(src,dtype=object)[mask]
    runs=[]; run=0
    for x in mask:
        if x: run+=1
        elif run: runs.append(run); run=0
    if run: runs.append(run)
    gaps_idx=np.diff(idx); gaps_ms=np.diff(mf_ts)*1000
    start,end=float(ts[0]),float(ts[-1]); edges=np.linspace(start,end,11)
    windows=np.clip(np.searchsorted(edges[1:],ts,side="right")+1,1,10)
    total=len(labels)
    dist=labels.attack_label.value_counts().rename_axis("sinif").reset_index(name="paket_sayisi")
    dist["oran_yuzde"]=dist.paket_sayisi/total*100
    dist.to_csv(out/"sinif_dagilimi.csv",index=False,encoding="utf-8-sig")
    wrows=[]
    for w in range(1,11):
        m=windows==w; n=int(m.sum()); k=int((m & mask).sum())
        wrows.append([f"W{w}",edges[w-1]-start,edges[w]-start,n,k,k/n*100 if n else 0])
    wdf=pd.DataFrame(wrows,columns=["pencere","baslangic_goreli_s","bitis_goreli_s","toplam_paket","M_F_paket","M_F_orani_yuzde"])
    wdf.to_csv(out/"zaman_pencereleri.csv",index=False,encoding="utf-8-sig")
    runsdf=pd.DataFrame({"burst_no":np.arange(1,len(runs)+1),"burst_uzunlugu_paket":runs})
    runsdf.to_csv(out/"burst_detaylari.csv",index=False,encoding="utf-8-sig")
    pd.DataFrame({"onceki_packet_id":idx[:-1]+1,"sonraki_packet_id":idx[1:]+1,
                  "paket_indeks_farki":gaps_idx,"gercek_zaman_araligi_ms":gaps_ms}).to_csv(
                  out/"M_F_zaman_araliklari.csv",index=False,encoding="utf-8-sig")
    counts=Counter(mf_src.tolist()); probs=np.array(list(counts.values()),dtype=float)/max(1,len(mf_src))
    entropy=float(-(probs*np.log2(probs)).sum()) if len(probs) else 0.0
    pd.DataFrame(counts.most_common(),columns=["kaynak_mac","M_F_paket_sayisi"]).to_csv(
        out/"M_F_kaynak_MAC.csv",index=False,encoding="utf-8-sig")
    raw=pd.DataFrame({"packet_id":ids,"timestamp_epoch_s":ts,"relative_time_s":ts-ts[0],
        "binary_label":labels.binary_label,"attack_label":labels.attack_label,"source_mac":src,"time_window":windows})
    raw.to_csv(out/"ham_paket_analiz.csv",index=False,encoding="utf-8-sig")
    summary={"pcap_packets":len(ts),"csv_rows":len(labels),"packet_ids_sequential":bool(seq_ok),
        "duration_s":float(end-start),"class_distribution":dict(zip(dist.sinif,dist.paket_sayisi.astype(int))),
        "mf_packets":int(mask.sum()),"mf_runs":len(runs),"mean_burst_length":float(np.mean(runs)),
        "max_burst_length":int(max(runs)),"mean_packet_index_gap":float(np.mean(gaps_idx)),
        "mean_interarrival_ms":float(np.mean(gaps_ms)),"median_interarrival_ms":float(np.median(gaps_ms)),
        "unique_source_macs_mf":len(counts),"source_mac_entropy_bits":entropy}
    (out/"ozet.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding="utf-8")
    # Grafikler
    plt.figure(figsize=(9,5)); d=dist.sort_values("paket_sayisi")
    plt.barh(d.sinif,d.paket_sayisi); plt.xlabel("Paket sayısı"); plt.ylabel("Sınıf")
    plt.title("TOW-IDS test veri seti sınıf dağılımı"); plt.tight_layout(); plt.savefig(out/"sinif_dagilimi.png",dpi=180); plt.close()
    plt.figure(figsize=(9,5)); plt.bar(wdf.pencere,wdf.M_F_paket)
    plt.xlabel("Eşit süreli pencere"); plt.ylabel("M_F paket sayısı")
    plt.title("M_F paketlerinin zaman pencerelerine dağılımı"); plt.tight_layout(); plt.savefig(out/"M_F_zaman_pencereleri.png",dpi=180); plt.close()
    print(json.dumps(summary,ensure_ascii=False,indent=2))
if __name__=="__main__": main()
