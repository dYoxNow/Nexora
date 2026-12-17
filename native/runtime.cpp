extern "C" void free(void *) noexcept;
extern "C" int _fltused = 0x9875;
class type_info {
public:
    virtual ~type_info() noexcept = default;
    static void operator delete(void *location) noexcept { free(location); }
    static void *operator new(decltype(sizeof(0)), void *storage) noexcept { return storage; }
private:
    void *cache;
    char name[1];
};
extern "C" type_info *construct_descriptor(void *storage) noexcept {
    return new (storage) type_info{};
}

