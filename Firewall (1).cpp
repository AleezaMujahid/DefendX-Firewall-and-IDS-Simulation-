#include "C:\Users\dell\OneDrive\Desktop\DSAPROJECT\Firewall (1).h"
#include <iostream>
#include <fstream>
#include <ctime>
#include "Utils.h" 

Firewall::Firewall() {}

bool Firewall::addRule(const std::string& ip, const std::string& action, int port, const std::string& protocol) {
    FirewallRule rule{action, port, protocol};
    ruleTable[ip].push_back(rule);
    return true;
}

void Firewall::loadRulesFromFile(const std::string& filename) {
    std::ifstream infile(filename);
    std::string ip, action, protocol;
    int port;
    while (infile >> ip >> action >> port >> protocol) {
        addRule(ip, action, port, protocol);
    }
}

void Firewall::removeRulesForIP(const std::string& ip) {
    ruleTable.erase(ip);
}

void Firewall::saveRulesToFile(const std::string& filename) const {
    std::ofstream outfile(filename);
    for (auto &pair : ruleTable) {
        for (auto &rule : pair.second) {
            outfile << pair.first << " " << rule.action << " " << rule.port << " " << rule.protocol << "\n";
        }
    }
}

std::vector<std::pair<std::string, FirewallRule>> Firewall::listRules() const {
    std::vector<std::pair<std::string, FirewallRule>> allRules;
    for (auto &pair : ruleTable) {
        for (auto &rule : pair.second) {
            allRules.push_back({pair.first, rule});
        }
    }
    return allRules;
}

std::string Firewall::checkPacket(const Packet& p) {
    auto it = ruleTable.find(p.srcIP);
    if (it != ruleTable.end()) {
        for (auto &rule : it->second) {
            if ((rule.port == p.port || rule.port == 0) && rule.protocol == p.protocol) {
                FirewallLog log{std::to_string(time(0)), rule.action, p.srcIP, p.port, p.protocol};
                logs.push_back(log);

                if (rule.action == "BLOCK") {
                    std::cout << COLOR_RED << "[FIREWALL] Blocked packet from: "
                              << p.srcIP << " (" << p.protocol << ":" << p.port << ")"
                              << COLOR_RESET << std::endl;
                } else {
                    std::cout << COLOR_GREEN << "[FIREWALL] Allowed packet from: "
                              << p.srcIP << " (" << p.protocol << ":" << p.port << ")"
                              << COLOR_RESET << std::endl;
                }

                return rule.action;
            }
        }
    }

    FirewallLog log{std::to_string(time(0)), "ALLOW", p.srcIP, p.port, p.protocol};
    logs.push_back(log);

    std::cout << COLOR_GREEN << "[FIREWALL] Allowed (no rule matched): "
              << p.srcIP << " (" << p.protocol << ":" << p.port << ")"
              << COLOR_RESET << std::endl;

    return "ALLOW";
}


void Firewall::displayLogs() const {
    for(auto &log : logs) {
        std::cout << log.timestamp << " " << log.result << " " << log.ip
                  << " " << log.port << " " << log.protocol << "\n";
    }
}

void Firewall::saveLogsToFile(const std::string& filename) const {
    std::ofstream outfile(filename);
    for(auto &log : logs) {
        outfile << log.timestamp << " " << log.result << " " << log.ip
                << " " << log.port << " " << log.protocol << "\n";
    }
}

std::vector<std::string> Firewall::getBlockedIPs() const {
    std::vector<std::string> blocked;
    for(auto &log : logs) {
        if(log.result == "BLOCK") blocked.push_back(log.ip);
    }
    return blocked;
}
