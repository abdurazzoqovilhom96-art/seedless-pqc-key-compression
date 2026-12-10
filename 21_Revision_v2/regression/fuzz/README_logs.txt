build_attempt1_FAILED.log (15:01:49): first build attempt via 'wsl bash -lc', in which the shell variable for the source
directory was lost in quoting, so no source file was found and nothing was built or run. The valid build and run are
recorded in fuzz.log (build_exit=0, 15:02:28) and smoke.log; they used run_fuzz.sh.
