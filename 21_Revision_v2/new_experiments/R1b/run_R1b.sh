#!/bin/bash
# R1b launcher (sequential; logical CPU 2 = Golden Cove core). Start only after R1 has finished.
T=../../../25_GitHub_Repository/seedless-pqc-key-compression/16_Raw_Results/E8/tables
mkdir -p data
date -Iseconds > data/run.log
for set in 768 1024; do
  tb=$T/b4_768_396.bin; [ $set = 1024 ] && tb=$T/b4_1024_527.bin
  ./r1b.exe $tb $set radix ct 2 200000 10000 data/r1_staged_${set}_radix_ct.csv 2>>data/run.log; echo "staged radix ct exit=$?" >> data/run.log
  ../R1/r1.exe $tb $set radix ct 2 200000 10000 data/r1_unstaged_${set}_radix_ct.csv 2>>data/run.log; echo "replication radix ct exit=$?" >> data/run.log
  ./r1b.exe $tb $set radix ref 2 50000 10000 data/r1_staged_${set}_radix_ref.csv 2>>data/run.log; echo "staged radix ref exit=$?" >> data/run.log
done
date -Iseconds >> data/run.log
(cd data && sha256sum r1_*.csv > manifest.sha256)
../../../.venv/Scripts/python.exe -I r1_analyse.py data data/R1b_results.json > data/R1b_summary.txt 2>&1
echo done >> data/run.log
