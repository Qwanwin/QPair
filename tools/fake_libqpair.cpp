// Fake libqpair.so for fail-closed tests: exports only ExecuteProgram.
// It must NOT be able to open a protected app: it has no JNI gate,
// no packer-patched share/pubhash slots, and no config verification.
extern "C" __attribute__((visibility("default"))) int ExecuteProgram(const char*) { return 0; }
