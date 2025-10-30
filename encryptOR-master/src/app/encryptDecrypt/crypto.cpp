#include "crypto.hpp"

#include <fstream>
#include <vector>
#include <string>
#include <memory>
#include <algorithm>
#include "../fileHanding/readEnv.cpp"
#include "../processes/task.hpp"

using namespace std;

static vector<char> readAll(std::fstream& f) {
    f.seekg(0, ios::end);
    size_t size = f.tellg();
    f.seekg(0, ios::beg);

    vector<char> buffer(size);
    if (size > 0)
        f.read(buffer.data(), size);
    return buffer;
}

static void writeAll(std::fstream& f, const vector<char>& buffer) {
    f.seekp(0, ios::beg);
    f.write(buffer.data(), buffer.size());
    f.flush();
}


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

int executeCAESAR(std::shared_ptr<Task> task) {
    readEnv env;
    std::string key = env.getEnv();

    if (key.empty()) return -1; 

    const int offset = (key[0]);
    const bool encrypting = (task->action == Action::ENCRYPT);

    std::fstream f = std::move(task->fStream);
    if (!f.is_open()) return -1;

    f.seekg(0, std::ios::end);
    std::size_t size = f.tellg();
    f.seekg(0, std::ios::beg);

    std::vector<unsigned char> buffer(size);
    if (size > 0)
        f.read(reinterpret_cast<char*>(buffer.data()), size);

    for (auto& ch : buffer) {
        if (encrypting)
            ch = ((ch + offset) % 256);
        else
            ch = ((ch - offset + 256) % 256);
    }

    f.clear();
    f.seekp(0, std::ios::beg);
    f.write(reinterpret_cast<char*>(buffer.data()), buffer.size());
    f.flush();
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
