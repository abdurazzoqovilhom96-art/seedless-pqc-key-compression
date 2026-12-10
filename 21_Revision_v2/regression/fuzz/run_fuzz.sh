#!/bin/bash
# F05 sanitizer fuzz test (run inside WSL Ubuntu). Usage: ./run_fuzz.sh <iters_mlkem> <iters_frodo> <log>
set -u
S=../../../25_GitHub_Repository/seedless-pqc-key-compression/12_Optimized_Implementation/src
T=../../../16_Raw_Results/E8/tables
{
  date -Iseconds; uname -sr; gcc --version | head -1
  gcc -O1 -g -std=gnu11 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
      -Wall -Wextra -Wno-unused-parameter -I$S -o fuzz fuzz.c $S/keccak.c $S/mlkem.c $S/mldsa.c $S/rrc.c $S/bignum.c \
      $S/b4.c $S/b4ct.c $S/frodo.c -lm
  echo "build_exit=$?"
  ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
      /usr/bin/time -v ./fuzz $T/b4_768_396.bin $T/b4_1024_527.bin "$1" "$2"
  echo "fuzz_exit=$?"
  date -Iseconds
} > "$3" 2>&1
