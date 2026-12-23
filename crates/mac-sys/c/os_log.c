// os_log is a macro that needs a literal format, so Rust reaches it through these functions.
#include <os/log.h>
#include <stdint.h>

os_log_t taillight_os_log_create(const char *subsystem, const char *category) {
    return os_log_create(subsystem, category);
}

void taillight_os_log(os_log_t log, uint8_t type, const char *message) {
    os_log_with_type(log, (os_log_type_t)type, "%{public}s", message);
}

void taillight_os_log_private(os_log_t log, uint8_t type, const char *message, const char *detail) {
    os_log_with_type(log, (os_log_type_t)type, "%{public}s %{private}s", message, detail);
}
