// Kali WSL core native bridge.
// Compiled inside Kali Linux and invoked by the Python core over wsl.exe.
// Provides JSON inventory and command execution without Win-KeX/GUI.

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <pwd.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

const char* kVersion = "1.0.0";

std::string json_escape(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (ch < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                    out << buf;
                } else {
                    out << ch;
                }
        }
    }
    out << '"';
    return out.str();
}

std::string read_text_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

std::string trim(const std::string& value) {
    size_t begin = value.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) return {};
    size_t end = value.find_last_not_of(" \t\r\n");
    return value.substr(begin, end - begin + 1);
}

std::vector<std::string> split(const std::string& value, char delimiter) {
    std::vector<std::string> parts;
    std::stringstream stream(value);
    std::string part;
    while (std::getline(stream, part, delimiter)) parts.push_back(part);
    return parts;
}

std::string json_string_array(const std::vector<std::string>& values) {
    std::ostringstream out;
    out << '[';
    for (size_t i = 0; i < values.size(); ++i) {
        if (i) out << ',';
        out << json_escape(values[i]);
    }
    out << ']';
    return out.str();
}

std::unordered_map<std::string, std::string> parse_os_release() {
    std::unordered_map<std::string, std::string> result;
    std::istringstream stream(read_text_file("/etc/os-release"));
    std::string line;
    while (std::getline(stream, line)) {
        auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        std::string key = trim(line.substr(0, pos));
        std::string value = trim(line.substr(pos + 1));
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
            value = value.substr(1, value.size() - 2);
        }
        result[key] = value;
    }
    return result;
}

long long read_meminfo_kb(const std::string& key) {
    std::istringstream stream(read_text_file("/proc/meminfo"));
    std::string line;
    while (std::getline(stream, line)) {
        if (line.rfind(key, 0) != 0) continue;
        std::istringstream line_stream(line.substr(key.size()));
        long long value = 0;
        line_stream >> value;
        return value;
    }
    return 0;
}

std::unordered_set<std::string> read_installed_packages() {
    std::unordered_set<std::string> installed;
    std::istringstream stream(read_text_file("/var/lib/dpkg/status"));
    std::string line;
    std::string package;
    bool is_installed = false;
    while (std::getline(stream, line)) {
        if (line.empty()) {
            if (is_installed && !package.empty()) installed.insert(package);
            package.clear();
            is_installed = false;
            continue;
        }
        if (line.rfind("Package: ", 0) == 0) {
            package = trim(line.substr(9));
        } else if (line.rfind("Status: ", 0) == 0) {
            is_installed = line.find("install ok installed") != std::string::npos;
        }
    }
    if (is_installed && !package.empty()) installed.insert(package);
    return installed;
}

bool executable_exists(const std::string& path) {
    return !path.empty() && access(path.c_str(), X_OK) == 0;
}

std::string resolve_command(const std::string& command) {
    if (command.empty()) return {};
    if (command.find('/') != std::string::npos) {
        return executable_exists(command) ? command : std::string();
    }
    const char* path_env = std::getenv("PATH");
    std::string path = path_env ? path_env : "/usr/local/bin:/usr/bin:/bin";
    for (const auto& directory : split(path, ':')) {
        if (directory.empty()) continue;
        std::string candidate = directory + "/" + command;
        if (executable_exists(candidate)) return candidate;
    }
    return {};
}

std::string first_executable_token(const std::string& exec) {
    std::string value = trim(exec);
    if (value.empty()) return {};
    auto shell_wrapper = value.find("exec-in-shell");
    if (shell_wrapper != std::string::npos) {
        auto quote = value.find('"', shell_wrapper);
        if (quote != std::string::npos) {
            auto end_quote = value.find('"', quote + 1);
            if (end_quote != std::string::npos) {
                return value.substr(quote + 1, end_quote - quote - 1);
            }
        }
    }
    std::istringstream stream(value);
    std::string token;
    while (stream >> token) {
        if (token == "env" || token == "sh" || token == "-c" ||
            token == "bash" || token == "sudo" || token == "pkexec") {
            continue;
        }
        if (token.find('=') != std::string::npos && token.find('/') == std::string::npos) {
            continue;
        }
        if (!token.empty() && token.front() == '"') token.erase(token.begin());
        if (!token.empty() && token.back() == '"') token.pop_back();
        return token;
    }
    return {};
}

std::map<std::string, std::string> parse_desktop_entry(const std::string& path) {
    std::map<std::string, std::string> entry;
    std::ifstream in(path);
    if (!in) return entry;
    std::string line;
    bool in_desktop_section = false;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            in_desktop_section = (line == "[Desktop Entry]");
            continue;
        }
        if (!in_desktop_section) continue;
        auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        entry[trim(line.substr(0, pos))] = trim(line.substr(pos + 1));
    }
    return entry;
}

void list_desktop_files(const std::string& directory, std::vector<std::string>& files) {
    DIR* dir = opendir(directory.c_str());
    if (!dir) return;
    while (auto* item = readdir(dir)) {
        std::string name = item->d_name;
        if (name.size() > 8 && name.compare(name.size() - 8, 8, ".desktop") == 0) {
            files.push_back(directory + "/" + name);
        }
    }
    closedir(dir);
}

int command_version() {
    std::cout << "{\"bridge\":\"kali_win_core\",\"version\":\"" << kVersion << "\"}\n";
    return 0;
}

int command_sysinfo() {
    auto os = parse_os_release();
    auto installed = read_installed_packages();
    std::string hostname = "unknown";
    char host_buffer[256] = {};
    if (gethostname(host_buffer, sizeof(host_buffer) - 1) == 0) hostname = host_buffer;
    std::string username = "unknown";
    if (auto* pw = getpwuid(getuid())) username = pw->pw_name;
    struct utsname uts {};
    std::string kernel = "unknown";
    if (uname(&uts) == 0) kernel = std::string(uts.release) + " " + uts.machine;
    std::string uptime = split(read_text_file("/proc/uptime"), ' ').front();
    auto load_parts = split(trim(read_text_file("/proc/loadavg")), ' ');
    std::vector<std::string> loads;
    for (size_t i = 0; i < std::min<size_t>(3, load_parts.size()); ++i) loads.push_back(load_parts[i]);
    struct statvfs fs {};
    unsigned long long disk_total = 0;
    unsigned long long disk_free = 0;
    if (statvfs("/", &fs) == 0) {
        disk_total = static_cast<unsigned long long>(fs.f_blocks) * fs.f_frsize;
        disk_free = static_cast<unsigned long long>(fs.f_bfree) * fs.f_frsize;
    }
    const char* wsl_distro = std::getenv("WSL_DISTRO_NAME");
    std::cout << "{"
              << "\"hostname\":" << json_escape(hostname)
              << ",\"user\":" << json_escape(username)
              << ",\"distro\":" << json_escape(os.count("PRETTY_NAME") ? os["PRETTY_NAME"] : "Kali Linux")
              << ",\"distro_id\":" << json_escape(os.count("ID") ? os["ID"] : "kali")
              << ",\"kernel\":" << json_escape(kernel)
              << ",\"uptime_seconds\":" << (uptime.empty() ? "0" : uptime)
              << ",\"cpu_count\":" << sysconf(_SC_NPROCESSORS_ONLN)
              << ",\"loadavg\":" << json_string_array(loads)
              << ",\"memory_total_kb\":" << read_meminfo_kb("MemTotal:")
              << ",\"memory_available_kb\":" << read_meminfo_kb("MemAvailable:")
              << ",\"disk_total_bytes\":" << disk_total
              << ",\"disk_free_bytes\":" << disk_free
              << ",\"installed_packages\":" << installed.size()
              << ",\"wsl\":" << (wsl_distro ? "true" : "false")
              << ",\"wsl_distro_name\":" << json_escape(wsl_distro ? wsl_distro : "")
              << "}\n";
    return 0;
}

struct Tool {
    std::string id, name, comment, exec, command, package, source;
    std::vector<std::string> categories;
    bool terminal = false, installed = false, available = false;
};

int command_tools() {
    auto installed = read_installed_packages();
    std::vector<std::string> files;
    list_desktop_files("/usr/share/kali-menu/applications", files);
    list_desktop_files("/usr/share/applications", files);
    std::sort(files.begin(), files.end());
    files.erase(std::unique(files.begin(), files.end()), files.end());

    std::map<std::string, Tool> tools;
    for (const auto& path : files) {
        auto entry = parse_desktop_entry(path);
        if (entry.empty()) continue;
        if (entry["NoDisplay"] == "true" || entry["Hidden"] == "true") continue;
        if (!entry.count("Categories") || !entry.count("Name")) continue;
        std::vector<std::string> categories;
        for (const auto& raw : split(entry["Categories"], ';')) {
            if (raw.rfind("kali-", 0) == 0 && raw != "kali-usual-applications") categories.push_back(raw);
        }
        if (categories.empty()) continue;
        std::string base = path.substr(path.find_last_of('/') + 1);
        std::string id = base.substr(0, base.size() - 8);
        std::string exec = entry["Exec"];
        std::string command = first_executable_token(exec);
        std::string resolved = resolve_command(command);
        std::string package = entry["X-Kali-Package"];
        bool is_installed = !package.empty() && installed.count(package) > 0;
        bool available = !resolved.empty() || is_installed;
        auto key = package.empty() ? (entry["Name"] + "|" + exec) : package;
        if (tools.count(key)) {
            auto& existing = tools[key];
            for (const auto& category : categories) {
                if (std::find(existing.categories.begin(), existing.categories.end(), category) == existing.categories.end()) {
                    existing.categories.push_back(category);
                }
            }
            existing.installed = existing.installed || is_installed;
            existing.available = existing.available || available;
            continue;
        }
        Tool tool;
        tool.id = id;
        tool.name = entry["Name"];
        tool.comment = entry["Comment"];
        tool.exec = exec;
        tool.command = resolved.empty() ? command : resolved;
        tool.package = package;
        tool.source = path.rfind("/usr/share/kali-menu/", 0) == 0 ? "kali-menu" : "applications";
        tool.terminal = entry["Terminal"] == "true";
        tool.installed = is_installed;
        tool.available = available;
        tool.categories = categories;
        tools[key] = std::move(tool);
    }

    size_t available_count = 0;
    size_t installed_count = 0;
    for (const auto& [key, tool] : tools) {
        (void)key;
        if (tool.available) ++available_count;
        if (tool.installed) ++installed_count;
    }
    std::cout << "{\"total\":" << tools.size()
              << ",\"available\":" << available_count
              << ",\"installed\":" << installed_count
              << ",\"tools\":[";
    bool first = true;
    for (const auto& [key, tool] : tools) {
        (void)key;
        if (!first) std::cout << ',';
        first = false;
        std::cout << "{"
                  << "\"id\":" << json_escape(tool.id)
                  << ",\"name\":" << json_escape(tool.name)
                  << ",\"comment\":" << json_escape(tool.comment)
                  << ",\"exec\":" << json_escape(tool.exec)
                  << ",\"command\":" << json_escape(tool.command)
                  << ",\"package\":" << json_escape(tool.package)
                  << ",\"source\":" << json_escape(tool.source)
                  << ",\"terminal\":" << (tool.terminal ? "true" : "false")
                  << ",\"installed\":" << (tool.installed ? "true" : "false")
                  << ",\"available\":" << (tool.available ? "true" : "false")
                  << ",\"categories\":" << json_string_array(tool.categories)
                  << "}";
    }
    std::cout << "]}\n";
    return 0;
}

int command_packages() {
    auto installed = read_installed_packages();
    std::vector<std::string> names(installed.begin(), installed.end());
    std::sort(names.begin(), names.end());
    std::cout << "{\"count\":" << names.size() << ",\"packages\":" << json_string_array(names) << "}\n";
    return 0;
}

void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

bool drain_fd(int fd, std::string& accumulated, size_t limit, bool& truncated) {
    char buffer[4096];
    while (true) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            if (accumulated.size() < limit) {
                size_t keep = std::min<size_t>(static_cast<size_t>(count), limit - accumulated.size());
                accumulated.append(buffer, keep);
                if (keep < static_cast<size_t>(count)) truncated = true;
            } else {
                truncated = true;
            }
            continue;
        }
        if (count == 0) return true;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
        return true;
    }
}

int command_exec(const std::vector<std::string>& arguments) {
    if (arguments.empty()) {
        std::cout << "{\"exit_code\":2,\"stdout\":\"\",\"stderr\":\"no command supplied\"}\n";
        return 2;
    }
    int out_pipe[2];
    int err_pipe[2];
    if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        std::cout << "{\"exit_code\":1,\"stdout\":\"\",\"stderr\":\"pipe failed\"}\n";
        return 1;
    }
    pid_t pid = fork();
    if (pid == -1) {
        std::cout << "{\"exit_code\":1,\"stdout\":\"\",\"stderr\":\"fork failed\"}\n";
        return 1;
    }
    if (pid == 0) {
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        std::vector<char*> argv;
        for (auto& arg : arguments) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        std::perror("execvp");
        _exit(127);
    }
    close(out_pipe[1]);
    close(err_pipe[1]);
    std::string stdout_data, stderr_data;
    bool truncated = false;
    const size_t limit = 256 * 1024;
    int out_fd = out_pipe[0];
    int err_fd = err_pipe[0];
    set_nonblocking(out_fd);
    set_nonblocking(err_fd);
    bool out_eof = false;
    bool err_eof = false;
    while (!out_eof || !err_eof) {
        fd_set read_set;
        FD_ZERO(&read_set);
        int max_fd = -1;
        if (!out_eof && out_fd >= 0) { FD_SET(out_fd, &read_set); max_fd = std::max(max_fd, out_fd); }
        if (!err_eof && err_fd >= 0) { FD_SET(err_fd, &read_set); max_fd = std::max(max_fd, err_fd); }
        if (max_fd < 0) break;
        int ready = select(max_fd + 1, &read_set, nullptr, nullptr, nullptr);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!out_eof && out_fd >= 0 && FD_ISSET(out_fd, &read_set)) {
            out_eof = drain_fd(out_fd, stdout_data, limit, truncated);
        }
        if (!err_eof && err_fd >= 0 && FD_ISSET(err_fd, &read_set)) {
            err_eof = drain_fd(err_fd, stderr_data, limit, truncated);
        }
    }
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);
    int status = 0;
    waitpid(pid, &status, 0);
    int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    std::cout << "{\"exit_code\":" << exit_code
              << ",\"truncated\":" << (truncated ? "true" : "false")
              << ",\"stdout\":" << json_escape(stdout_data)
              << ",\"stderr\":" << json_escape(stderr_data)
              << "}\n";
    return exit_code;
}

}  // namespace

int main(int argc, char** argv) {
    std::string command = argc > 1 ? argv[1] : "--version";
    try {
        if (command == "--version" || command == "-v") return command_version();
        if (command == "--sysinfo") return command_sysinfo();
        if (command == "--tools") return command_tools();
        if (command == "--packages") return command_packages();
        if (command == "--exec") {
            std::vector<std::string> arguments;
            int start = 2;
            if (start < argc && std::string(argv[start]) == "--") ++start;
            for (int i = start; i < argc; ++i) arguments.emplace_back(argv[i]);
            return command_exec(arguments);
        }
        std::cout << "{\"error\":\"unknown command\",\"command\":" << json_escape(command) << "}\n";
        return 2;
    } catch (const std::exception& exc) {
        std::cout << "{\"error\":" << json_escape(exc.what()) << "}\n";
        return 1;
    }
}
