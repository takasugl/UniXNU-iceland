# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Prepare OPD2513 board sources in a separate v0.5 checkout."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tomllib

PORT = Path(__file__).resolve().parent
PACKAGE = PORT.parents[1] / 'package'
REVISION = 'c530ee36a90956786ba73ec1c40f53da05abe3bd'
HOOKS = {
    "iceland-freezer-early-bootarg.patch": '''\
diff --git a/osfmk/vm/vm_compressor.c b/osfmk/vm/vm_compressor.c
--- a/osfmk/vm/vm_compressor.c
+++ b/osfmk/vm/vm_compressor.c
@@ -806,6 +806,13 @@
 \t */
 \tvm_size_t       c_segments_arr_size = 0;
 \tstruct c_slot_mapping tmp_slot_ptr;
+#if CONFIG_FREEZE
+\tchar bootarg_name[32];
+
+\tif (PE_parse_boot_argn("-disable_freezer_cseg_acct", bootarg_name, sizeof(bootarg_name))) {
+\t\tfreezer_incore_cseg_acct = FALSE;
+\t}
+#endif /* CONFIG_FREEZE */
\x20
 \t/* The segment size can be overwritten by a boot-arg */
 \tif (!PE_parse_boot_argn("vm_compressor_segment_buffer_size", &c_seg_bufsize, sizeof(c_seg_bufsize))) {
''',
    "iceland-gpu-scheduler-hook.patch": '''\
diff --git a/osfmk/kern/sched_prim.c b/osfmk/kern/sched_prim.c
--- a/osfmk/kern/sched_prim.c
+++ b/osfmk/kern/sched_prim.c
@@ -5127,6 +5127,29 @@ sched_p_cluster_cpu_mask(void)
 #endif
 }
\x20
+/*
+ * Adreno740 calls this weak hook after a successful non-compositor GPU
+ * submission.  A renderer that is not already bound gets a soft binding to
+ * the P cluster so repeated submits do not drift back to the efficiency
+ * cores.  Explicit affinity and existing soft bindings are never replaced,
+ * and repeated calls for the same thread are a no-op.
+ */
+void
+sheng_sched_note_gpu_client_thread(void)
+{
+#if __AMP__
+\tthread_t thread = current_thread();
+
+\tif (thread == THREAD_NULL ||
+\t    thread->bound_processor != PROCESSOR_NULL ||
+\t    thread->sched_pri >= BASEPRI_RTQUEUES ||
+\t    thread->th_bound_pset_id != THREAD_BOUND_PSET_NONE) {
+\t\treturn;
+\t}
+\t(void)thread_soft_bind_pset_type(thread, 'P');
+#endif
+}
+
 processor_t
 choose_processor(
 \tprocessor_set_t         starting_pset,
''',
}


def prepare(workspace):
    def git(*args):
        return subprocess.check_output(['git', '-C', workspace, *args], text=True).strip()

    if git('rev-parse', 'HEAD') != REVISION:
        raise ValueError('Expected the public YouNiXNU iceland v0.5 tag')
    drivers = workspace / 'external/drivers'
    kernel = workspace / 'device/oneplus/iceland/patches/xnu-12377'
    power = drivers / 'IcelandPower'
    sensors = drivers / 'IcelandAudio/sensors'
    curve = power / 'IcelandBacklightCurve.h'
    test = power / 'tests/test_backlight_curve.py'
    for path in [sensors, curve, test, *(kernel / name for name in HOOKS)]:
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)
    for path in (PACKAGE / 'sensors').rglob('*'):
        if path.is_file() and path.suffix in {'.cpp', '.h', '.c', '.py'}:
            target = sensors / path.relative_to(PACKAGE / 'sensors')
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    test.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PACKAGE / 'power/tests' / test.name, test)
    shutil.copyfile(PACKAGE / 'power' / curve.name, curve)
    patches = [PORT / 'board.patch', PORT / 'gpu.patch']
    git('apply', '--check', *patches)
    git('apply', *patches)
    series = tomllib.loads((kernel / 'series.toml').read_text())
    pins = {entry['file']: entry['sha256'] for entry in series['patch']}
    for name, text in HOOKS.items():
        if hashlib.sha256(text.encode()).hexdigest() != pins[name]:
            raise ValueError(name)
        (kernel / name).write_text(text)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    prepare(parser.parse_args().workspace.resolve())
