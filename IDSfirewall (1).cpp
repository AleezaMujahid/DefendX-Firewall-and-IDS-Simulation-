

#include <iostream>
#include <fstream>
#include <unordered_map>
#include <vector>
#include <string>
#include <ctime>
#include <chrono>
#include <regex>
#include <map>
#include <cstring>
#include <thread>
#include <random>
#include <algorithm>
#include <sstream>
#include <iomanip>
// Color Codes
#define RESET   "\033[0m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define BLUE    "\033[34m"
#define CYAN    "\033[36m"
#define MAGENTA "\033[35m"


using namespace std;

bool isValidIP(const string& ip) {
    regex r(R"(^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$)");
    if (!regex_match(ip, r)) return false;
    stringstream ss(ip); string part; vector<int> octets;
    while (getline(ss, part, '.')) {
        int x = stoi(part);
        if (x < 0 || x > 255) return false;
        octets.push_back(x);
    }
    if (octets.size() != 4) return false;
    if (octets[0] == 0 || octets[0] == 127) return false;
    if (octets[0] == 169 && octets[1] == 254) return false;
    return true;
}

bool isValidPort(int port) { return port >= 0 && port <= 65535; }

bool isValidProtocol(const string& p) {
    string proto = p; transform(proto.begin(), proto.end(), proto.begin(), ::toupper);
    return proto == "TCP" || proto == "UDP" || proto == "HTTP" || proto == "HTTPS" ||
           proto == "ICMP" || proto == "ANY";
}

// [NEW] Thread-safe time formatting
string getCurrentTime() {
    auto t = chrono::system_clock::to_time_t(chrono::system_clock::now());
    stringstream ss;
    ss << put_time(localtime(&t), "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

// ----------------- PACKET STRUCT -----------------
struct Packet {
    string srcIP;
    string destIP;
    int port;
    string protocol;
    string payload;
};

// ----------------- FIREWALL RULE -----------------
struct FirewallRule {
    string action;  // ALLOW / BLOCK
    int port;
    string protocol;
};

// ----------------- FIREWALL LOG ENTRY -----------------
struct FirewallLog {
    string timestamp;
    string result;
    string ip;
    int port;
    string protocol;
};

// ----------------- FIREWALL CLASS -----------------
class Firewall {
private:
    unordered_map<string, vector<FirewallRule>> ruleTable; // allow multiple rules per IP
    vector<FirewallLog> logs;

    string getCurrentTime() const {
    	return ::getCurrentTime();
      
    }

    void logResult(const FirewallLog& log) {
        cout << log.result << " -----> " << log.ip
             << " on port " << log.port
             << " using " << log.protocol << endl;

        ofstream out("firewall_logs.txt", ios::app);
        if (out.is_open()) {
            out << "[" << log.timestamp << "] "
                << log.result << " -----> "
                << log.ip << " on port " << log.port
                << " using " << log.protocol << "\n";
            out.close();
        }
    }

public:
    Firewall() {
        cout << "Firewall Initialized Successfully." << endl;
    }

    bool addRule(const string& ip, const string& action, int port, const string& protocol) {
        if (!isValidIP(ip)) { cout << "[ERROR] Invalid IP: " << ip << endl; return false; }
        if (!isValidPort(port)) { cout << "[ERROR] Invalid port: " << port << endl; return false; }
        if (!isValidProtocol(protocol)) { cout << "[ERROR] Invalid protocol: " << protocol << endl; return false; }
        string act = action; transform(act.begin(), act.end(), act.begin(), ::toupper);
        if (act != "ALLOW" && act != "BLOCK") { cout << "[ERROR] Action must be ALLOW or BLOCK\n"; return false; }

        ruleTable[ip].push_back({act, port, protocol});
        cout << "[RULE ADDED] " << act << " " << ip << " " << port << " " << protocol << endl;
        return true;
    }
    
    void loadRulesFromFile(const string& filename) {
        ifstream file(filename);
        if (!file.is_open()) {
            cerr << "Error: Could not open " << filename << endl;
            return;
        }

        string action, ip, protocol;
        int port;
        int count = 0;

        auto start = chrono::high_resolution_clock::now();
        while (file >> action >> ip >> port >> protocol) {
            if(addRule(ip, action, port, protocol)) count++;
        }
        auto end = chrono::high_resolution_clock::now();
        chrono::duration<double, milli> duration = end - start;

        cout << "Rules loaded successfully (" << count << " entries)" << endl;
        cout << "Loading Time: " << duration.count() << " ms\n";
        file.close();
    }

    // Add BLOCK rule (auto-blacklist). Also write a firewall log entry.
    void addBlockRule(const string& ip) {
    	if (!isValidIP(ip)) return; 
        // Check if IP already has a BLOCK rule
        auto it = ruleTable.find(ip);
        bool alreadyBlocked = false;
        if (it != ruleTable.end()) {
            for (auto &r : it->second) {
                if (r.action == "BLOCK" && r.port == 0 && r.protocol == "ANY") {
                    alreadyBlocked = true;
                    break;
                }
            }
        }

        if (alreadyBlocked) return;

        // Add BLOCK rule to ruleTable
        FirewallRule rule;
        rule.action = "BLOCK";
        rule.port = 0;
        rule.protocol = "ANY";
        ruleTable[ip].push_back(rule);

        cout << "[FIREWALL] Auto-block added for IP: " << ip << endl;

        // Append to firewall_rules.txt
        ofstream out("firewall_rules.txt", ios::app);
        if (out.is_open()) {
            out << "BLOCK " << ip << " 0 ANY\n";
            out.close();
        }

        // Immediately log the auto-block to firewall logs (so blocked IPs show up)
        FirewallLog flog = { getCurrentTime(), "Blocked (auto-blacklist)", ip, 0, "ANY" };
        logs.push_back(flog);
        logResult(flog);
    }

    // Remove all rules for an IP and rewrite firewall_rules.txt
    void removeRulesForIP(const string& ip) {
        auto it = ruleTable.find(ip);
        if (it == ruleTable.end()) {
            cout << "[FIREWALL] No rules found for " << ip << endl;
            return;
        }
        ruleTable.erase(it);
        saveRulesToFile("firewall_rules.txt");
        cout << "[FIREWALL] Removed all rules for " << ip << " and updated firewall_rules.txt\n";
    }

    // Rewrite firewall_rules.txt from in-memory ruleTable
    void saveRulesToFile(const string& filename) const {
        ofstream out(filename);
        if (!out.is_open()) {
            cerr << "Error: Could not open " << filename << " for writing.\n";
            return;
        }
        for (const auto &kv : ruleTable) {
            const string &ip = kv.first;
            for (const auto &r : kv.second) {
                out << r.action << " " << ip << " " << r.port << " " << r.protocol << "\n";
            }
        }
        out.close();
        cout << "[FIREWALL] Rules saved to " << filename << endl;
    }

    // Return a copy of current rules for inspection
    vector<pair<string, FirewallRule>> listRules() const {
        vector<pair<string, FirewallRule>> out;
        for (const auto &kv : ruleTable) {
            for (const auto &r : kv.second) {
                out.emplace_back(kv.first, r);
            }
        }
        return out;
    }

    // ----------------- CHECK PACKET -----------------
   
string checkPacket(const Packet& p) {

    // Basic Validations
    if (!isValidIP(p.srcIP) || !isValidIP(p.destIP))
        return string(RED) + "Blocked" + RESET;

    if (!isValidPort(p.port) || !isValidProtocol(p.protocol))
        return string(RED) + "Blocked" + RESET;

    if (p.srcIP == p.destIP)
        return string(RED) + "Blocked" + RESET;

    string result = "Allowed";

    // 1) Check Destination IP Rules
    auto it = ruleTable.find(p.destIP);
    if (it != ruleTable.end()) {
        for (auto& rule : it->second) {

            if ((rule.port == p.port || rule.port == 0) &&
                (rule.protocol == p.protocol || rule.protocol == "ANY")) {

                result = (rule.action == "ALLOW")
                         ? (string(GREEN) + "Allowed" + RESET)
                         : (string(RED) + "Blocked" + RESET);
                break;
            }
        }
    }

    // 2) Check Source IP Rules (IDS auto-blacklist)
    it = ruleTable.find(p.srcIP);
    if (it != ruleTable.end()) {
        for (auto& rule : it->second) {

            if ((rule.port == p.port || rule.port == 0) &&
                (rule.protocol == p.protocol || rule.protocol == "ANY")) {

                if (rule.action == "BLOCK")
                    result = string(RED) + "Blocked" + RESET;

                break;
            }
        }
    }

    // Log the result
    FirewallLog log = {getCurrentTime(), result, p.destIP, p.port, p.protocol};
    logs.push_back(log);
    logResult(log);

    return result;
}

    void displayLogs() const {
    cout << BLUE << "\n--- Firewall Logs ---\n" << RESET;

    for (auto& log : logs) {

        bool isAllowed = (log.result.find("Allowed") != string::npos);

        cout << YELLOW << "[" << log.timestamp << "] " << RESET
             << (isAllowed ? GREEN : RED) << log.result << RESET
             << " -----> "
             << CYAN << log.ip << RESET
             << " on port " << MAGENTA << log.port << RESET
             << " using " << BLUE << log.protocol << RESET
             << "\n";
    }
}


    void saveLogsToFile(const string& filename) const {
        ofstream out(filename, ios::app);
        if (!out.is_open()) {
            cerr << "Error: Could not open log file.\n";
            return;
        }
        for (auto& log : logs) {
            out << "[" << log.timestamp << "] "
                << log.result << " -----> "
                << log.ip << " on port " << log.port
                << " using " << log.protocol << "\n";
        }
        out.close();
        cout << "Logs saved to " << filename << endl;
    }

    vector<string> getBlockedIPs() const {
        vector<string> blocked;
        for (auto& kv : ruleTable) {
            for (auto& r : kv.second) {
                if (r.action == "BLOCK") {
                    blocked.push_back(kv.first);
                    break;
                }
            }
        }
        return blocked;
    }
};

// ----------------- IDS STRUCT / CLASS -----------------
struct LogNode {
    int severity;
    string srcIP, destIP, payload, status, signature;
    time_t timestamp;
    LogNode* left;
    LogNode* right;
    int height;

    LogNode(int sev, string src, string dest, string pay, string stat, string sig)
        : severity(sev), srcIP(src), destIP(dest), payload(pay), status(stat),
          signature(sig), timestamp(time(nullptr)), left(nullptr), right(nullptr), height(1) {}
};

class IDS {
private:
    LogNode* root;
    vector<string> signatures;
    vector<string> whitelist;                    // safe payloads
    vector<string> suspiciousKeywords;           // heuristic substrings
    map<string,int> ipFrequency;
    map<string, vector<LogNode*>> ipIndex;
    map<string,bool> blacklisted;
    int totalPackets;
    int totalAlerts;
    int countSafe;
    int countAlert;
    int countSuspicious;
    int countUnknownSafe;
    Firewall* firewall;

    int height(LogNode* node) { return node ? node->height : 0; }
    int getBalance(LogNode* node) { return node ? height(node->left)-height(node->right) : 0; }
    LogNode* rightRotate(LogNode* y) {
        LogNode* x = y->left;
        LogNode* T2 = x->right;
        x->right = y;
        y->left = T2;
        y->height = max(height(y->left), height(y->right))+1;
        x->height = max(height(x->left), height(x->right))+1;
        return x;
    }
    LogNode* leftRotate(LogNode* x) {
        LogNode* y = x->right;
        LogNode* T2 = y->left;
        y->left = x;
        x->right = T2;
        x->height = max(height(x->left), height(x->right))+1;
        y->height = max(height(y->left), height(y->right))+1;
        return y;
    }

    LogNode* insert(LogNode* node, LogNode* newNode) {
        if (!node) return newNode;
        if (newNode->severity < node->severity)
            node->left = insert(node->left, newNode);
        else
            node->right = insert(node->right, newNode);

        node->height = max(height(node->left), height(node->right))+1;
        int balance = getBalance(node);

        if (balance>1 && newNode->severity<node->left->severity) return rightRotate(node);
        if (balance<-1 && newNode->severity>=node->right->severity) return leftRotate(node);
        if (balance>1 && newNode->severity>=node->left->severity) {
            node->left = leftRotate(node->left);
            return rightRotate(node);
        }
        if (balance<-1 && newNode->severity<node->right->severity) {
            node->right = rightRotate(node->right);
            return leftRotate(node);
        }
        return node;
    }

    void inorder(LogNode* node) {
        if (!node) return;
        inorder(node->left);
        printLog(node);
        inorder(node->right);
    }

    void printLog(LogNode* node) {
        char* timeStr = ctime(&node->timestamp);
        timeStr[strlen(timeStr)-1]='\0';
        cout << "[Severity " << node->severity << "] "
             << node->srcIP << " -> " << node->destIP
             << " | Status: " << node->status;
        if (!node->signature.empty()) cout << " | Matched: " << node->signature;
        if (blacklisted[node->srcIP]) cout << " | AUTO-BLOCKED";
        cout << " | Time: " << timeStr << endl;
    }

    void exportLogs(LogNode* node, ofstream &out) {
        if (!node) return;
        exportLogs(node->left,out);
        char* timeStr = ctime(&node->timestamp);
        timeStr[strlen(timeStr)-1]='\0';
        out << "[Severity " << node->severity << "] "
            << node->srcIP << " -> " << node->destIP
            << " | " << node->status;
        if (!node->signature.empty()) out << " | Matched: " << node->signature;
        if (blacklisted[node->srcIP]) out << " | AUTO-BLOCKED";
        out << " | Time: " << timeStr << endl;
        exportLogs(node->right,out);
    }

    void clear(LogNode* node) {
        if (!node) return;
        clear(node->left);
        clear(node->right);
        delete node;
    }

    void addToFirewallBlacklist(const string& ip) {
        if (blacklisted[ip]) return;
        blacklisted[ip]=true;
        if (firewall) firewall->addBlockRule(ip);
        else {
            ofstream fw("firewall_rules.txt", ios::app);
            if (fw.is_open()) fw << "BLOCK " << ip << " 0 ANY\n";
            fw.close();
        }
        cout << "[AUTO-BLACKLIST] IP " << ip << " added\n";
    }

    void logToFile(LogNode* node) {
        ofstream out("ids_logs.txt", ios::app);
        if (!out.is_open()) return;
        char* timeStr = ctime(&node->timestamp);
        timeStr[strlen(timeStr)-1]='\0';
        out << "[Severity " << node->severity << "] "
            << node->srcIP << " -> " << node->destIP
            << " | " << node->status;
        if (!node->signature.empty()) out << " | Matched: " << node->signature;
        if (blacklisted[node->srcIP]) out << " | AUTO-BLOCKED";
        out << " | Time: " << timeStr << endl;
        out.close();
    }

    bool containsSuspicious(const string &payload, string &matchedKeyword) {
        string low = payload;
        // lowercase copy for case-insensitive search
        transform(low.begin(), low.end(), low.begin(), ::tolower);
        for (auto &kw : suspiciousKeywords) {
            string lkw = kw;
            transform(lkw.begin(), lkw.end(), lkw.begin(), ::tolower);
            if (low.find(lkw) != string::npos) {
                matchedKeyword = kw;
                return true;
            }
        }
        return false;
    }

    bool inWhitelist(const string &payload) {
        string low = payload;
        transform(low.begin(), low.end(), low.begin(), ::tolower);
        for (auto &s : whitelist) {
            string ls = s;
            transform(ls.begin(), ls.end(), ls.begin(), ::tolower);
            if (low.find(ls) != string::npos) return true;
        }
        return false;
    }

public:
    IDS(Firewall* fw=nullptr)
        : root(nullptr), totalPackets(0), totalAlerts(0),
          countSafe(0), countAlert(0), countSuspicious(0), countUnknownSafe(0),
          firewall(fw)
    {
        // default suspicious keywords (editable)
        suspiciousKeywords = {
            "drop table", "union select", "script>", "wget ", "malicious",
            "attack", "injection", "payload", "xss", "sql"
        };
    }
    ~IDS(){ clear(root); }

    void loadSignatures(const string &filename) {
        ifstream file(filename);
        string line;
        while (getline(file,line))
            if (!line.empty()) signatures.push_back(line);
        file.close();
        cout << "[IDS] Loaded " << signatures.size() << " attack signatures." << endl;
    }

    void loadWhitelist(const string &filename) {
        ifstream file(filename);
        string line;
        if (!file.is_open()) {
            // fallback defaults if file missing
            whitelist = {"normal traffic", "ping", "status ok", "regular traffic", "user login", "GET /"};
            cout << "[IDS] No safe_payloads.txt found — using small default whitelist (" << whitelist.size() << " entries)." << endl;
            return;
        }
        while (getline(file,line)) {
            if (!line.empty()) whitelist.push_back(line);
        }
        file.close();
        cout << "[IDS] Loaded " << whitelist.size() << " whitelist (safe) patterns." << endl;
    }

    // expose detectSignature so other components can query
    bool detectSignature(const string &payload,string &matchedPattern){
        for(auto &sig:signatures){
            regex pattern(sig, regex_constants::icase);
            if(regex_search(payload,pattern)){
                matchedPattern=sig;
                return true;
            }
        }
        return false;
    }

    // New combined logic: signatures -> whitelist -> suspicious-substring -> unknown-safe
    void inspectPacket(const string &srcIP,const string &destIP,const string &payload){
        totalPackets++;
        ipFrequency[srcIP]++;

        string matched = "";
        bool matchedSig = detectSignature(payload, matched);

        string status;
        int severity = 1;
        bool autoBlock = false;

        if (matchedSig) {
            // Known signature -> ALERT
            status = "ALERT";
            severity = 3;
            totalAlerts++;
            countAlert++;
            autoBlock = true;           // keep previous behavior: block known attacks
        } else if (inWhitelist(payload)) {
            // explicit safe whitelist match
            status = "SAFE";
            severity = 1;
            countSafe++;
        } else {
            // not in signatures and not whitelisted => check suspicious substrings
            string matchedKeyword;
            if (containsSuspicious(payload, matchedKeyword)) {
                status = "UNKNOWN-SUSPICIOUS";
                severity = 2;
                matched = matchedKeyword;
                countSuspicious++;
                autoBlock = true;
            } else {
                status = "UNKNOWN-SAFE";
                severity = 1;
                matched = "Unknown Signature";
                countUnknownSafe++;
                // do NOT auto-block unknown-safe
            }
        }

        // if matchedSig, matched already holds signature; otherwise matched may hold keyword or Unknown Signature
        if (matchedSig) {
            // matched already holds the signature (from detectSignature)
        } else if (matched.empty()) {
            // if not set yet and not signature, set to "Unknown Signature"
            matched = (status == "UNKNOWN-SAFE") ? "Unknown Signature" : matched;
        }

        if (autoBlock) addToFirewallBlacklist(srcIP);

        LogNode* newLog=new LogNode(severity,srcIP,destIP,payload,status,matched);
        root = insert(root,newLog);
        ipIndex[srcIP].push_back(newLog);
        ipIndex[destIP].push_back(newLog);

        logToFile(newLog);

        cout << "[IDS] Packet inspected -> " << status;
        if (!matched.empty()) cout << " (Matched: " << matched << ")";
        if (autoBlock) cout << " [AUTO-BLOCKED]";
        cout << endl;
    }

    void displayLogs(){ cout<<"\n--- IDS Logs ---\n"; inorder(root); }

    void findByIP(const string &ip){
        cout<<"\n--- Search Results for IP: "<<ip<<" ---\n";
        if(ipIndex.find(ip)==ipIndex.end()){ cout<<"No records found.\n"; return;}
        for(auto* node:ipIndex[ip]) printLog(node);
    }

    void exportToFile(const string &filename){
        ofstream out(filename);
        if(!out.is_open()){ cout<<"Error opening file for export.\n"; return;}
        exportLogs(root,out);
        out.close();
        cout<<"\n[IDS] Logs exported to "<<filename<<endl;
    }

    void showSummary(){
        cout<<"\n--- IDS Summary ---\n";
        cout<<"Total Packets Analyzed: "<<totalPackets<<endl;
        cout<<"Total Alerts (known sigs): "<<countAlert<<endl;
        cout<<"Total Suspicious (heuristic): "<<countSuspicious<<endl;
        cout<<"Total Unknown-but-not-suspicious: "<<countUnknownSafe<<endl;
        cout<<"Total Safe (whitelist): "<<countSafe<<endl;
        cout<<"Unique IPs Monitored: "<<ipFrequency.size()<<endl;
    }

    void showBlacklistedIPs() {
        cout << "\n--- IDS Auto-Blacklisted IPs ---\n";
        if (blacklisted.empty()) {
            cout << "None\n";
            return;
        }
        for (auto& kv : blacklisted) {
            if (kv.second) cout << kv.first << endl;
        }
    }
};

//-------PACKET SIMULATOR CLASS ------
class PacketSimulator {
private:
    Firewall* firewall;
    IDS* ids;

    // we will generate true-random IPs (private or public) instead of a fixed list
    vector<string> maliciousPayloads = {"wget http malicious link","SQL injection attempt","XSS payload"};
    vector<string> safePayloads = {"Normal Traffic Data","GET /index.html","DNS query for example.com","SSH handshake","User login"};

    std::mt19937 rng;

public:
    PacketSimulator(Firewall* fw, IDS* idsptr);
    string generateRandomIP();
    int generateRandomPort();
    string generateRandomProtocol();
    string generateRandomPayload();
    void printPacketstatus(const Packet& p, const string& status);
    void displayProgress(int current , int total);
    vector<Packet> generatePackets(int n);
    void runSimulation(int n);
};

PacketSimulator::PacketSimulator(Firewall* fw, IDS* idsptr){
    firewall = fw;
    ids = idsptr ;
    std::random_device rd;
    rng.seed(rd());
}

//-----RANDOM PACKET GENERATION FUNCTIONS -----
string PacketSimulator::generateRandomIP(){
    // 70% private, 30% public
    std::uniform_real_distribution<> prob(0.0, 1.0);
    double p = prob(rng);

    if (p < 0.7) {
        // pick one private range
        std::uniform_int_distribution<> pick(0,2);
        int choice = pick(rng);
        std::uniform_int_distribution<> octet(0,255);
        if (choice == 0) { // 10.x.x.x
            return "10." + to_string(octet(rng)) + "." + to_string(octet(rng)) + "." + to_string(octet(rng));
        } else if (choice == 1) { // 172.16-31.x.x
            std::uniform_int_distribution<> sec(16,31);
            return "172." + to_string(sec(rng)) + "." + to_string(octet(rng)) + "." + to_string(octet(rng));
        } else { // 192.168.x.x
            return "192.168." + to_string(octet(rng)) + "." + to_string(octet(rng));
        }
    } else {
        // public IP — avoid special/reserved ranges simply (keep first octet 1..223 except 10,127,169)
        std::uniform_int_distribution<> first(1,223);
        int a;
        while (true) {
            a = first(rng);
            if (a == 10 || a == 127 || a == 169 || a == 192) continue; // avoid some reserved/potential private
            break;
        }
        std::uniform_int_distribution<> octet(0,255);
        return to_string(a) + "." + to_string(octet(rng)) + "." + to_string(octet(rng)) + "." + to_string(octet(rng));
    }
}

int PacketSimulator::generateRandomPort(){
    std::uniform_int_distribution<> port(1,65535);
    return port(rng);
}

string PacketSimulator ::generateRandomProtocol(){
    std::uniform_real_distribution<> p(0.0,1.0);
    double r = p(rng);
    if (r < 0.55) return "TCP";
    if (r < 0.8) return "UDP";
    if (r < 0.95) return "HTTP";
    return "ICMP";
}

string PacketSimulator::generateRandomPayload(){
    // 60% safe, 25% malicious (from known maliciousPayloads), 15% unknown (will trigger Unknown Signature)
    std::uniform_real_distribution<> p(0.0,1.0);
    double r = p(rng);
    if (r < 0.6) {
        std::uniform_int_distribution<> ix(0, (int)safePayloads.size()-1);
        return safePayloads[ix(rng)];
    }
    if (r < 0.85) {
        std::uniform_int_distribution<> ix(0, (int)maliciousPayloads.size()-1);
        return maliciousPayloads[ix(rng)];
    }
    // unknown payload — random gibberish (unlikely to match signatures.txt)
    std::uniform_int_distribution<> len(6,18);
    int L = len(rng);
    string s;
    std::uniform_int_distribution<> ch(33,126);
    for (int i=0;i<L;i++) s.push_back((char)ch(rng));
    return s;
}
//-----PRINT PACKET STATUS -----

void PacketSimulator::printPacketstatus(const Packet& p, const std::string& status) {

    string color = (status == "ALLOW") ? GREEN : RED;

    cout << YELLOW << "[Packet] " << RESET
         << CYAN << p.srcIP << RESET << ":"
         << MAGENTA << p.port << RESET
         << " Protocol: " << BLUE << p.protocol << RESET
         << " → Status: " << color << status << RESET
         << endl;
}


//-----DISPLAY PROGRESS BAR -----
void PacketSimulator::displayProgress(int current , int total){
    int barWidth = 40;
    float progress = (float)current / total;
    cout << "[";
    int pos = (int)(barWidth * progress);
    for (int i = 0; i < barWidth; ++i) {
        if (i < pos) cout << "=";
        else if (i == pos) cout << ">";
        else cout << " ";
    }
    cout << "] " << int(progress * 100.0) << " %\r";
    cout.flush();
}

//-----GENERATE MULTIPLE PACKETS -----
vector<Packet> PacketSimulator::generatePackets(int n){
    vector<Packet> packets;
    for (int i=0 ; i<n ; i++){
        Packet p;
        p.srcIP = generateRandomIP();
        p.destIP = generateRandomIP();
        while(p.destIP==p.srcIP){
            p.destIP = generateRandomIP();
        };
        p.port = generateRandomPort();
        p.protocol = generateRandomProtocol();
        p.payload = generateRandomPayload();
        packets.push_back(p);
    }
    return packets;
}

//-----RUN SIMULATION -----
void PacketSimulator::runSimulation(int n){
    vector<Packet> packets = generatePackets(n);
    cout << "\n[Simulation] Starting packet processing...\n";
    for (int i=0 ; i<n ; i++){
        displayProgress(i+1,n);
        string decision = firewall->checkPacket(packets[i]);
        printPacketstatus(packets[i],decision);
        if (decision=="Allowed" && ids!=nullptr){
            ids->inspectPacket(packets[i].srcIP,packets[i].destIP,packets[i].payload);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100)); // Simulate processing delay
    }
    cout << "\n[Simulation] Packet processing complete.\n";
}

// ----------------- small CLI helpers (used by CLI flags) -----------------
bool hasCommand(int argc, char* argv[], const std::string& command) {
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == command) return true;
    }
    return false;
}
std::string getCommandValue(int argc, char* argv[], const std::string& command) {
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == command && i + 1 < argc) {
            return argv[i + 1];
        }
    }
    return "";
}

// ----------------- Interactive menu (keeps previous features intact) -----------------
void interactiveMenu(Firewall &fw, IDS &ids, PacketSimulator &sim) {
    while (true) {
        cout << "\n=== MENU ===\n"
             << "1) Run demo traffic (the built-in sample set)\n"
             << "2) Run packet simulator (random) - specify number\n"
             << "3) Show firewall logs\n"
             << "4) Show IDS logs\n"
             << "5) Show IDS summary\n"
             << "6) Show auto-blacklisted IPs (IDS)\n"
             << "7) Show firewall rules\n"
             << "8) Add firewall rule\n"
             << "9) Remove all rules for an IP\n"
             << "10) Export IDS logs to file\n"
             << "11) Save firewall rules to file\n"
             << "0) Exit\n"
             << "Choice: ";
        int choice;
        if (!(cin >> choice)) {
            cin.clear();
            string junk;
            getline(cin, junk);
            cout << "Invalid input.\n";
            continue;
        }

        if (choice == 0) break;

        if (choice == 1) {
            // Demo traffic: same as main's sample
            vector<Packet> packets = {
                {"192.168.1.0","10.0.0.1",80,"TCP","Normal traffic data"},
                {"192.168.1.19","10.0.0.2",22,"TCP","Normal traffic data"},
                {"192.168.1.12","10.0.0.3",80,"TCP","Repeated login attempt from same source"},
                {"192.168.1.13","10.0.0.8",80,"TCP","Repeated login attempt from same source"},
                {"192.168.1.13","10.0.0.9",80,"TCP","Repeated login attempt from same source"},
                {"192.168.1.13","10.0.0.10",8080,"TCP","wget http malicious link"},
                {"192.168.1.16","10.0.0.11",443,"TCP","GET /home"},
                {"10.0.0.9","10.0.0.10",53,"UDP","DNS query for example.com"},
                {"192.168.1.13","10.0.0.13",80,"TCP","Normal traffic data"},
                {"192.168.1.15","10.0.0.5",8080,"TCP","wget http malicious link"}
            };
            for (size_t i = 0; i < packets.size(); ++i) {
                cout << "\n[Demo Packet " << i+1 << "] " << packets[i].srcIP << " -> " << packets[i].destIP << endl;
                string decision = fw.checkPacket(packets[i]);
                if (decision == "Blocked") {
                    cout << "[Firewall] Packet blocked. Skipping IDS inspection.\n";
                    continue;
                }
                ids.inspectPacket(packets[i].srcIP, packets[i].destIP, packets[i].payload);
                // check again after IDS auto-block may have added rule
                decision = fw.checkPacket(packets[i]);
                if (decision == "Blocked") cout << "[Firewall] Packet blocked due to IDS auto-blacklist.\n";
            }
        } else if (choice == 2) {
            cout << "How many random packets? ";
            int n;
            cin >> n;
            if (n <= 0) { cout << "Invalid number\n"; continue; }
            sim.runSimulation(n);
        } else if (choice == 3) {
            fw.displayLogs();
        } else if (choice == 4) {
            ids.displayLogs();
        } else if (choice == 5) {
            ids.showSummary();
        } else if (choice == 6) {
            ids.showBlacklistedIPs();
            auto blocked = fw.getBlockedIPs();
            if (!blocked.empty()) {
                cout << "\n--- Firewall blocked IPs (from rules) ---\n";
                for (auto &ip : blocked) cout << ip << "\n";
            }
        } else if (choice == 7) {
            auto rules = fw.listRules();
            cout << "\n--- Firewall Rules ---\n";
            if (rules.empty()) cout << "No rules loaded.\n";
            for (auto &p : rules) {
                cout << p.second.action << " " << p.first << " " << p.second.port << " " << p.second.protocol << "\n";
            }
        } else if (choice == 8) {
        	string ip, action, proto;
    int port;

    cout << "IP: ";
    if (!(cin >> ip) || !isValidIP(ip)) {
        cout << "[ERROR] Invalid IP address!\n";
        cin.clear(); cin.ignore(10000, '\n');
        continue;   // Go back to menu - don't proceed
    }

    cout << "Action (ALLOW/BLOCK): ";
    if (!(cin >> action)) {
        cout << "[ERROR] Invalid action!\n";
        cin.clear(); cin.ignore(10000, '\n');
        continue;
    }
    transform(action.begin(), action.end(), action.begin(), ::toupper);
    if (action != "ALLOW" && action != "BLOCK") {
        cout << "[ERROR] Action must be ALLOW or BLOCK!\n";
        continue;
    }

    cout << "Port (0 for any): ";
    if (!(cin >> port) || !isValidPort(port)) {
        cout << "[ERROR] Invalid port number! (0-65535)\n";
        cin.clear(); cin.ignore(10000, '\n');
        continue;
    }

    cout << "Protocol (TCP/UDP/ANY/HTTP/ICMP): ";
    if (!(cin >> proto) || !isValidProtocol(proto)) {
        cout << "[ERROR] Invalid protocol!\n";
        cin.clear(); cin.ignore(10000, '\n');
        continue;
    }

    // Only if ALL inputs are valid - add the rule
    if (fw.addRule(ip, action, port, proto)) {
        cout << "[SUCCESS] Rule added successfully!\n";
        cout << "   " << action << " " << ip << " " << port << " " << proto << endl;
        cout << "   Use option 11 to save rules permanently.\n";
    }
   } else if (choice == 9) {
            string ip;
            cout << "IP to remove rules for: "; cin >> ip;
            fw.removeRulesForIP(ip);
        } else if (choice == 10) {
            cout << "Exporting IDS logs to ids_export.txt ...\n";
            ids.exportToFile("ids_export.txt");
        } else if (choice == 11) {
            fw.saveRulesToFile("firewall_rules.txt");
        } else {
            cout << "Unknown choice.\n";
        }
    }
}

// ----------------- MAIN -----------------
int main(int argc, char* argv[]) {
    cout << BLUE << "==============================================\n";
cout << "         DefendX : Firewall & IDS Simulation   \n";
cout << "==============================================\n" << RESET;

    // Handle commands first
    if (argc > 1) {
        Firewall fw;
        fw.loadRulesFromFile("firewall_rules.txt");
        IDS ids(&fw);
        ids.loadSignatures("signatures.txt");
        ids.loadWhitelist("safe_payloads.txt");
        
        if (hasCommand(argc, argv, "--simulate")) {
            std::string value = getCommandValue(argc, argv, "--simulate");
            int packetCount = std::stoi(value);
            PacketSimulator simulator(&fw, &ids);
            simulator.runSimulation(packetCount);
        }

        if (hasCommand(argc, argv, "--summary")) {
            fw.displayLogs();
            ids.displayLogs();
            ids.showSummary();
        }

        if (hasCommand(argc, argv, "--show-logs")) {
            fw.displayLogs();
            ids.displayLogs();
        }

        return 0;
    }

    // If no commands, start interactive menu
    cout << "\n=== Network Security System (Firewall + IDS) ===\n";

    Firewall fw;
    fw.loadRulesFromFile("firewall_rules.txt");

    IDS ids(&fw);
    ids.loadSignatures("signatures.txt");
    ids.loadWhitelist("safe_payloads.txt");


    PacketSimulator simulator(&fw, &ids);

    cout << "\n[System] Initialization complete. Entering interactive menu...\n\n";
    interactiveMenu(fw, ids, simulator);

    cout << "\n[System] Exiting. Goodbye.\n";
    return 0;
	}
