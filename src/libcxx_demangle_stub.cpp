// libc++abi 的 cxa_demangle.cpp.o 有 ~110KB 的反编译器代码；模组从不调用 __cxa_demangle
// （没有任何 std::type_info::name()/demangle 调用），但链接 libc++_static+libc++abi 时
// 会被它的一个未定义引用整块拉进来。这里提供 hidden 的空实现满足链接，不改变任何行为。
#include <cstddef>
extern "C" __attribute__((visibility("hidden"))) char *__cxa_demangle(const char *, char *, size_t *, int *) {
    return nullptr;
}
