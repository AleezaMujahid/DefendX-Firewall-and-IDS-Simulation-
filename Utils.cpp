#include "Utils.h"
#include <fstream>
#include <sstream>
#include <random>
#include <ctime>

namespace Utils {

std::string generateRandomIP() {
    static std::mt19937 rng(time(0));
    std::uniform_int_distribution<int> dist(0, 255);
    return std::to_string(dist(rng)) + "." + std::to_string(dist(rng)) + "." +
           std::to_string(dist(rng)) + "." + std::to_string(dist(rng));
}

int generateRandomPort() {
    static std::mt19937 rng(time(0));
    std::uniform_int_distribution<int> dist(1, 65535);
    return dist(rng);
}

std::string generateRandomProtocol() {
    static std::vector<std::string> protocols = {"TCP", "UDP", "ICMP"};
    static std::mt19937 rng(time(0));
    std::uniform_int_distribution<int> dist(0, protocols.size() - 1);
    return protocols[dist(rng)];
}

std::string generateRandomPayload() {
    static std::vector<std::string> payloads = {
        "GET /index.html", "DROP TABLE users;", "SELECT * FROM logs;",
        "malware_signature", "normal_traffic", "attack_payload"
    };
    static std::mt19937 rng(time(0));
    std::uniform_int_distribution<int> dist(0, payloads.size() - 1);
    return payloads[dist(rng)];
}

std::vector<std::string> readLinesFromFile(const std::string& filename) {
    std::vector<std::string> lines;
    std::ifstream infile(filename);
    std::string line;
    while (std::getline(infile, line)) {
        if(!line.empty())
            lines.push_back(line);
    }
    return lines;
}

void writeLinesToFile(const std::string& filename, const std::vector<std::string>& lines) {
    std::ofstream outfile(filename);
    for(const auto& line : lines) {
        outfile << line << "\n";
    }
}

}
