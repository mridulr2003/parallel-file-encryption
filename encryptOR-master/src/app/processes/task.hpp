#ifndef TASK_HPP
#define TASK_HPP
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>

#include "../fileHanding/IO.hpp"

enum class Action { ENCRYPT,
                    DECRYPT };

enum class Cipher { BLOCK,
                    OTPAD,
                    CAESAR,
                    VIGNERE
};

struct Task {
    std::string filePath;
    std::fstream fStream;
    std::string keybuf;

    Action action;
    Cipher cipher;

    Task(std::fstream &&stream, std::string filePath, std::string key, Action act, Cipher ciph)
        : fStream(std::move(stream))
        , filePath(filePath)
        , keybuf(key)
        , action(act)
        , cipher(ciph)
        {

        }
};

#endif