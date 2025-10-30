#include "crypto.hpp"

#include <fstream>
#include <vector>
#include <string>
#include <memory>
#include <algorithm>
#include "../fileHanding/readEnv.cpp"
#include "../processes/task.hpp"

using namespace std;

// Utility: read entire file into memory efficiently
static vector<char> readAll(std::fstream& f) {
    f.seekg(0, ios::end);
    size_t size = f.tellg();
    f.seekg(0, ios::beg);

    vector<char> buffer(size);
    if (size > 0)
        f.read(buffer.data(), size);
    return buffer;
}

// Utility: write entire buffer back efficiently
static void writeAll(std::fstream& f, const vector<char>& buffer) {
    f.seekp(0, ios::beg);
    f.write(buffer.data(), buffer.size());
    f.flush();
}

// Optimized XOR-based BLOCK cipher
int executeBLOCK(std::shared_ptr<Task> task) {
    string key = task->keybuf;
    fstream f = std::move(task->fStream);
    if (!f.is_open()) return -1;

    vector<char> buffer = readAll(f);
    if (buffer.empty()) return 0;

    size_t keyLen = key.size();
    size_t idx = 0;

    for (auto& ch : buffer) {
        ch ^= key[idx];
        idx = (idx + 1) % keyLen;
    }

    f.clear();
    writeAll(f, buffer);
    f.close();
    return 0;
}

// Optimized Caesar cipher
int executeCAESAR(std::shared_ptr<Task> task) {
    readEnv env;
    string key = env.getEnv();
    const int offset = static_cast<unsigned char>(key[0]);
    fstream f = std::move(task->fStream);
    if (!f.is_open()) return -1;

    vector<char> buffer = readAll(f);
    if (buffer.empty()) return 0;

    for (auto& ch : buffer)
        ch = static_cast<unsigned char>((ch + offset) % 256);

    f.clear();
    writeAll(f, buffer);
    f.close();
    return 0;
}

// Optimized one-time pad
int executeOTPAD(std::shared_ptr<Task> task) {
    string key = task->keybuf;
    fstream f = std::move(task->fStream);
    if (!f.is_open()) return -1;

    vector<char> buffer = readAll(f);
    if (buffer.empty()) return 0;

    const size_t keyLen = key.size();
    size_t idx = 0;
    for (auto& ch : buffer) {
        ch ^= key[idx];
        idx = (idx + 1) % keyLen;
    }

    f.clear();
    writeAll(f, buffer);
    f.close();
    return 0;
}

// Optimized Vigenere-like cipher
int executeVIGNERE(std::shared_ptr<Task> task) {
    readEnv env;
    string key = env.getEnv();
    fstream f = std::move(task->fStream);
    if (!f.is_open()) return -1;

    vector<char> buffer = readAll(f);
    if (buffer.empty()) return 0;

    const size_t keyLen = key.size();
    const int offset = (task->action == Action::ENCRYPT) ? 0 : 256;

    for (auto& ch : buffer)
        ch = key[(static_cast<unsigned char>(ch) + offset) % keyLen];

    f.clear();
    writeAll(f, buffer);
    f.close();
    return 0;
}
