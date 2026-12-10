#!/bin/bash
# R1 launcher (sequential; logical CPU 2 = Golden Cove core)
T=../../../25_GitHub_Repository/seedless-pqc-key-compression/16_Raw_Results/E8/tables
mkdir -p data
date -Iseconds > data/run.log
for set in 768 1024; do
  tb=$T/b4_768_396.bin; [ $set = 1024 ] && tb=$T/b4_1024_527.bin
  ./r1.exe $tb $set radix ct 2 200000 10000 data/r1_${set}_radix_ct.csv 2>>data/run.log; echo "radix ct exit=$?" >> data/run.log
  ./r1.exe $tb $set radix ref 2 50000 10000 data/r1_${set}_radix_ref.csv 2>>data/run.log; echo "radix ref exit=$?" >> data/run.log
  for m in rank0 ranktop invalid full; do
    ./r1.exe $tb $set $m ct 2 100000 10000 data/r1_${set}_${m}_ct.csv 2>>data/run.log; echo "$m ct exit=$?" >> data/run.log
  done
done
date -Iseconds >> data/run.log
(cd data && sha256sum r1_*.csv > manifest.sha256)
../../../.venv/Scripts/python.exe -I r1_analyse.py data data/R1_results.json > data/R1_summary.txt 2>&1
echo done >> data/run.log
