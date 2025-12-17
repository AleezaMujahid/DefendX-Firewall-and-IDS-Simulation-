#pragma once
#include <string>
#include <vector>
#include <unordered_map>
#include "Packet.h"

struct FirewallRule {
    std::string action;
    int port;
    std::string protocol;
};

struct FirewallLog {
    std::string timestamp;
    std::string result;
    std::string ip;
    int port;
    std::string protocol;
};

class Firewall {
private:
    std::unordered_map<std::string, std::vector<FirewallRule>> ruleTable;
    std::vector<FirewallLog> logs;

public:
    Firewall();
    bool addRule(const std::string& ip, const std::string& action, int port, const std::string& protocol);
    void loadRulesFromFile(const std::string& filename);
    void removeRulesForIP(const std::string& ip);
    void saveRulesToFile(const std::string& filename) const;
    std::vector<std::pair<std::string, FirewallRule>> listRules() const;
    std::string checkPacket(const Packet& p);
    void displayLogs() const;
    void saveLogsToFile(const std::string& filename) const;
    std::vector<std::string> getBlockedIPs() const;
};
