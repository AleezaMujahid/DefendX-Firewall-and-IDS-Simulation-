#pragma once
#include <string>
#include <vector>
#include <map>
#include "Firewall.h"

struct LogNode {
    int severity;
    std::string srcIP, destIP, payload, status, signature;
    time_t timestamp;
    LogNode* left;
    LogNode* right;
    int height;

    LogNode(int sev, std::string src, std::string dest, std::string pay, std::string stat, std::string sig);
};

class IDS {
private:
    LogNode* root;
    std::vector<std::string> signatures;
    std::vector<std::string> whitelist;
    std::vector<std::string> suspiciousKeywords;
    std::map<std::string,int> ipFrequency;
    std::map<std::string, std::vector<LogNode*>> ipIndex;
    std::map<std::string,bool> blacklisted;
    Firewall* firewall;

    LogNode* insert(LogNode* node, LogNode* newNode);
    void inorder(LogNode* node);
    void printLog(LogNode* node);
    void addToFirewallBlacklist(const std::string& ip);
    void logToFile(LogNode* node);
    bool containsSuspicious(const std::string &payload, std::string &matchedKeyword);
    bool inWhitelist(const std::string &payload);

public:
    IDS(Firewall* fw=nullptr);
    ~IDS();
    void loadSignatures(const std::string &filename);
    void loadWhitelist(const std::string &filename);
    bool detectSignature(const std::string &payload, std::string &matchedPattern);
    void inspectPacket(const std::string &srcIP,const std::string &destIP,const std::string &payload);
    void displayLogs();
    void findByIP(const std::string &ip);
    void exportToFile(const std::string &filename);
    void showSummary();
    void showBlacklistedIPs();
};
