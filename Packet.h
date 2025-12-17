#pragma once
#include <string>

struct Packet {
    std::string srcIP;
    std::string destIP;
    int port;
    std::string protocol;
    std::string payload;
    
};
