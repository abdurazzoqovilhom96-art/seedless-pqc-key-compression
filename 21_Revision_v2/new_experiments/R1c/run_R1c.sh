#!/bin/bash
# R1c launcher (sequential; one pinned process at a time). See R1c_protocol.md.
T=../../../25_GitHub_Repository/seedless-pqc-key-compression/16_Raw_Results/E8/tables
PROBE=../../../25_GitHub_Repository/seedless-pqc-key-compression/12_Optimized_Implementation/bin_e10/coreprobe.exe
mkdir -p data
date -Iseconds > data/run.log
$PROBE > data/coreprobe.txt 2>&1
grep -q "cpu=2 .*kind=P" data/coreprobe.txt && grep -q "cpu=12 .*kind=E" data/coreprobe.txt || { echo "core check failed" >> data/run.log; exit 1; }
declare -A CPU=([P]=2 [E]=12)
seed=101
tab() { if [ "$1" = 768 ]; then echo $T/b4_768_396.bin; else echo $T/b4_1024_527.bin; fi; }
run() {  # build core set mode impl n
  local out=data/r1_$1_$2_$3_$4_$5.csv
  ./r1c_$1.exe $(tab $3) $3 $4 $5 ${CPU[$2]} $6 10000 $out $seed 2>>data/run.log
  echo "$1 $2 $3 $4 $5 seed=$seed exit=$? $(date -Iseconds)" >> data/run.log
  seed=$((seed + 1))
}
for b in O2 O3 Os; do for c in P E; do for s in 768 1024; do
  run $b $c $s key ct 100000
  run $b $c $s key ref 100000
done; done; done
for s in 768 1024; do for m in rank0 ranktop invalid full; do run O2 P $s $m ct 100000; done; done
for s in 768 1024; do run O2 P $s radix ct 200000; run O2 P $s radix ref 200000; done
date -Iseconds >> data/run.log
(cd data && sha256sum r1_*.csv > manifest.sha256)
../../../.venv/Scripts/python.exe -I r1_analyse.py data data/R1c_results.json > data/R1c_summary.txt 2>&1
../../../.venv/Scripts/python.exe -I r1c_decide.py data/R1c_results.json data/R1c_decision.json > data/R1c_decision.txt 2>&1
echo done >> data/run.log
