// OWASP Vulnerable Web Applications Directory (VWAD) resource tool.
// Reads owasp_resources.json (captured from https://vwad.owasp.org/?as=) with
// a small self-contained JSON parser and lists/searches resources.
//
// Build: g++ -std=c++17 -O2 -Wall -Wextra -Werror owasp_resources.cpp -o owasp_resources

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<Json> array;
    std::map<std::string, Json> object;

    bool is_object() const { return type == Type::Object; }
    bool is_array() const { return type == Type::Array; }
    const Json* get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
    std::string string_or_empty() const { return type == Type::String ? string : std::string(); }
    std::vector<std::string> string_list() const {
        std::vector<std::string> result;
        if (type != Type::Array) return result;
        for (const auto& item : array) {
            if (item.type == Type::String) result.push_back(item.string);
        }
        return result;
    }
};

class Parser {
public:
    explicit Parser(const std::string& text) : text_(text) {}

    Json parse() {
        Json value = parse_value();
        skip_ws();
        if (pos_ != text_.size()) throw std::runtime_error("trailing characters after JSON value");
        return value;
    }

private:
    const std::string& text_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[pos_]))) ++pos_;
    }

    char peek() {
        skip_ws();
        if (pos_ >= text_.size()) throw std::runtime_error("unexpected end of JSON");
        return text_[pos_];
    }

    void expect(char expected) {
        if (peek() != expected) {
            throw std::runtime_error(std::string("expected '") + expected + "' in JSON");
        }
        ++pos_;
    }

    static void append_utf8(std::string& out, unsigned int code) {
        if (code <= 0x7F) {
            out.push_back(static_cast<char>(code));
        } else if (code <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (code >> 6)));
            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        } else if (code <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (code >> 12)));
            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (code >> 18)));
            out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        }
    }

    unsigned int parse_hex4() {
        if (pos_ + 4 > text_.size()) throw std::runtime_error("invalid unicode escape");
        unsigned int value = 0;
        for (int i = 0; i < 4; ++i) {
            char ch = text_[pos_++];
            value <<= 4;
            if (ch >= '0' && ch <= '9') value |= static_cast<unsigned int>(ch - '0');
            else if (ch >= 'a' && ch <= 'f') value |= static_cast<unsigned int>(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') value |= static_cast<unsigned int>(ch - 'A' + 10);
            else throw std::runtime_error("invalid hex digit in unicode escape");
        }
        return value;
    }

    std::string parse_string() {
        expect('"');
        std::string result;
        while (pos_ < text_.size()) {
            char ch = text_[pos_++];
            if (ch == '"') return result;
            if (ch != '\\') {
                result.push_back(ch);
                continue;
            }
            if (pos_ >= text_.size()) throw std::runtime_error("unterminated escape");
            char esc = text_[pos_++];
            switch (esc) {
                case '"': result.push_back('"'); break;
                case '\\': result.push_back('\\'); break;
                case '/': result.push_back('/'); break;
                case 'b': result.push_back('\b'); break;
                case 'f': result.push_back('\f'); break;
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                case 'u': {
                    unsigned int code = parse_hex4();
                    if (code >= 0xD800 && code <= 0xDBFF && pos_ + 2 <= text_.size() &&
                        text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        unsigned int low = parse_hex4();
                        if (low >= 0xDC00 && low <= 0xDFFF) {
                            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        }
                    }
                    append_utf8(result, code);
                    break;
                }
                default: throw std::runtime_error("unknown escape sequence");
            }
        }
        throw std::runtime_error("unterminated string");
    }

    Json parse_number() {
        skip_ws();
        size_t start = pos_;
        while (pos_ < text_.size() && (std::isdigit(static_cast<unsigned char>(text_[pos_])) ||
                                       text_[pos_] == '-' || text_[pos_] == '+' || text_[pos_] == '.' ||
                                       text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
        }
        Json value;
        value.type = Json::Type::Number;
        value.number = std::stod(text_.substr(start, pos_ - start));
        return value;
    }

    Json parse_array() {
        expect('[');
        Json value;
        value.type = Json::Type::Array;
        if (peek() == ']') {
            ++pos_;
            return value;
        }
        while (true) {
            value.array.push_back(parse_value());
            char next = peek();
            if (next == ',') {
                ++pos_;
                continue;
            }
            if (next == ']') {
                ++pos_;
                return value;
            }
            throw std::runtime_error("expected ',' or ']' in array");
        }
    }

    Json parse_object() {
        expect('{');
        Json value;
        value.type = Json::Type::Object;
        if (peek() == '}') {
            ++pos_;
            return value;
        }
        while (true) {
            std::string key = parse_string();
            expect(':');
            value.object.emplace(std::move(key), parse_value());
            char next = peek();
            if (next == ',') {
                ++pos_;
                continue;
            }
            if (next == '}') {
                ++pos_;
                return value;
            }
            throw std::runtime_error("expected ',' or '}' in object");
        }
    }

    Json parse_value() {
        char ch = peek();
        if (ch == '"') {
            Json value;
            value.type = Json::Type::String;
            value.string = parse_string();
            return value;
        }
        if (ch == '{') return parse_object();
        if (ch == '[') return parse_array();
        if (ch == 't' && text_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            Json value;
            value.type = Json::Type::Bool;
            value.boolean = true;
            return value;
        }
        if (ch == 'f' && text_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            Json value;
            value.type = Json::Type::Bool;
            return value;
        }
        if (ch == 'n' && text_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            return Json();
        }
        if (ch == '-' || std::isdigit(static_cast<unsigned char>(ch))) return parse_number();
        throw std::runtime_error(std::string("unexpected character in JSON: ") + ch);
    }
};

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

std::string join(const std::vector<std::string>& values, const std::string& separator) {
    std::string out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i) out += separator;
        out += values[i];
    }
    return out;
}

std::string json_escape(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (ch < 0x20) out << ' ';
                else out << static_cast<char>(ch);
        }
    }
    out << '"';
    return out.str();
}

struct Options {
    std::string file = "owasp_resources.json";
    std::string collection;
    std::string technology;
    std::string search;
    bool list = false;
    bool hosted = false;
    bool collections = false;
    bool json = false;
    bool markdown = false;
};

void print_usage() {
    std::cout << "owasp_resources [options]\n"
              << "  --file <path>           Path to owasp_resources.json (default: owasp_resources.json)\n"
              << "  --list                  List registry resources (default action)\n"
              << "  --collection <name>     Filter by collection: offline, container, online, mobile, platform\n"
              << "  --technology <name>     Filter by technology\n"
              << "  --search <text>         Filter by free text\n"
              << "  --hosted                List openly hosted vulnerable websites\n"
              << "  --collections           Show collection counts\n"
              << "  --markdown              Output resources as markdown\n"
              << "  --json                  Output JSON\n";
}

bool parse_options(int argc, char** argv, Options& options) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&](std::string& target) -> bool {
            if (i + 1 >= argc) return false;
            target = argv[++i];
            return true;
        };
        if (arg == "--file") { if (!next(options.file)) return false; }
        else if (arg == "--collection") { if (!next(options.collection)) return false; }
        else if (arg == "--technology") { if (!next(options.technology)) return false; }
        else if (arg == "--search") { if (!next(options.search)) return false; }
        else if (arg == "--list") options.list = true;
        else if (arg == "--hosted") options.hosted = true;
        else if (arg == "--collections") options.collections = true;
        else if (arg == "--json") options.json = true;
        else if (arg == "--markdown") options.markdown = true;
        else if (arg == "--help" || arg == "-h") { print_usage(); std::exit(0); }
        else {
            std::cerr << "Unknown option: " << arg << "\n";
            return false;
        }
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (!parse_options(argc, argv, options)) {
        print_usage();
        return 2;
    }
    std::ifstream in(options.file, std::ios::binary);
    if (!in) {
        std::cerr << "Could not open " << options.file << "\n";
        return 1;
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    const std::string contents = buffer.str();
    Json root;
    try {
        Parser parser(contents);
        root = parser.parse();
    } catch (const std::exception& exc) {
        std::cerr << "JSON parse error: " << exc.what() << "\n";
        return 1;
    }
    const Json* resources = root.get("resources");
    const Json* hosted = root.get("hosted_websites");
    if (!resources || !resources->is_array()) {
        std::cerr << "Registry has no resources array\n";
        return 1;
    }
    const std::string needle = lower(options.search);
    const std::string collection_filter = lower(options.collection);
    const std::string technology_filter = lower(options.technology);

    if (options.hosted) {
        if (hosted && hosted->is_array()) {
            if (options.json) std::cout << "[";
            bool first = true;
            for (const auto& item : hosted->array) {
                const auto* name = item.get("name");
                const auto* url = item.get("url");
                if (options.json) {
                    if (!first) std::cout << ",";
                    first = false;
                    std::cout << "\n  {\"name\":" << json_escape(name ? name->string_or_empty() : "")
                              << ",\"url\":" << json_escape(url ? url->string_or_empty() : "") << "}";
                } else {
                    std::cout << (name ? name->string_or_empty() : "") << "  " << (url ? url->string_or_empty() : "") << "\n";
                }
            }
            if (options.json) std::cout << "\n]\n";
        }
        return 0;
    }

    if (options.collections) {
        std::map<std::string, int> counts;
        for (const auto& entry : resources->array) {
            const Json* collections = entry.get("collections");
            if (!collections) continue;
            for (const auto& name : collections->string_list()) counts[name]++;
        }
        counts["total"] = static_cast<int>(resources->array.size());
        if (hosted && hosted->is_array()) counts["hosted"] = static_cast<int>(hosted->array.size());
        for (const auto& [name, count] : counts) std::cout << name << "  " << count << "\n";
        return 0;
    }

    std::vector<const Json*> matched;
    for (const auto& entry : resources->array) {
        const Json* collections = entry.get("collections");
        const Json* technologies = entry.get("technologies");
        auto list = [](const Json* node) { return node ? node->string_list() : std::vector<std::string>{}; };
        auto entry_collections = list(collections);
        auto entry_technologies = list(technologies);
        if (!collection_filter.empty()) {
            bool found = false;
            for (const auto& value : entry_collections) if (lower(value) == collection_filter) found = true;
            if (!found) continue;
        }
        if (!technology_filter.empty()) {
            bool found = false;
            for (const auto& value : entry_technologies) if (lower(value) == technology_filter) found = true;
            if (!found) continue;
        }
        if (!needle.empty()) {
            std::string haystack;
            for (const char* field : {"name", "slug", "url", "description", "notes", "author", "badge"}) {
                if (const Json* node = entry.get(field)) haystack += " " + node->string_or_empty();
            }
            for (const auto& value : entry_collections) haystack += " " + value;
            for (const auto& value : entry_technologies) haystack += " " + value;
            if (lower(haystack).find(needle) == std::string::npos) continue;
        }
        matched.push_back(&entry);
    }

    if (options.markdown) {
        std::cout << "| # | Name | Collections | Technologies | URL |\n";
        std::cout << "| ---: | --- | --- | --- | --- |\n";
        for (const Json* entry : matched) {
            const Json* name = entry->get("name");
            const Json* url = entry->get("url");
            const Json* position = entry->get("position");
            auto list = [](const Json* node) { return node ? node->string_list() : std::vector<std::string>{}; };
            std::cout << "| " << (position ? static_cast<long long>(position->number) : 0) << " | "
                      << (name ? name->string_or_empty() : "") << " | "
                      << join(list(entry->get("collections")), ", ") << " | "
                      << join(list(entry->get("technologies")), ", ") << " | "
                      << (url ? url->string_or_empty() : "") << " |\n";
        }
        return 0;
    }

    if (options.json) {
        std::cout << "[";
        bool first = true;
        for (const Json* entry : matched) {
            if (!first) std::cout << ",";
            first = false;
            std::cout << "\n  {\"position\":" << static_cast<long long>(entry->get("position") ? entry->get("position")->number : 0)
                      << ",\"name\":" << json_escape(entry->get("name") ? entry->get("name")->string_or_empty() : "")
                      << ",\"url\":" << json_escape(entry->get("url") ? entry->get("url")->string_or_empty() : "") << "}";
        }
        std::cout << "\n]\n";
        return 0;
    }

    for (const Json* entry : matched) {
        const Json* name = entry->get("name");
        const Json* url = entry->get("url");
        auto list = [](const Json* node) { return node ? node->string_list() : std::vector<std::string>{}; };
        std::string collections_text = join(list(entry->get("collections")), ",");
        std::cout << (name ? name->string_or_empty() : "") << "  [" << collections_text << "]  "
                  << (url ? url->string_or_empty() : "") << "\n";
    }
    std::cout << "Total: " << matched.size() << "\n";
    return 0;
}
