// Sample target library for QPair native-link tests.
// Before protection it has no DT_NEEDED on libqpair.so; the packer
// prepends DT_NEEDED libqpair.so (PairIP-style), so libqpair and its
// integrity constructor load before this library. ExecuteProgram is
// declared weak: present only when libqpair.so is linked in, which is
// exactly the protected case. It grants nothing by itself.
#include <android/log.h>
extern "C" __attribute__((weak)) int ExecuteProgram(const char* program);
static volatile int g_sample_ctor = 0;
__attribute__((constructor, used)) static void qpairSampleCtor() {
    g_sample_ctor = 1;
    int ep = ExecuteProgram ? ExecuteProgram("qpair_sample") : -99;
    __android_log_print(ANDROID_LOG_INFO, "QPairSample",
        "libqpair_sample constructor, ExecuteProgram=%d", ep);
}
extern "C" __attribute__((visibility("default"))) int qpair_sample_ready() {
    return g_sample_ctor;
}
