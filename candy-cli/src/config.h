// SPDX-License-Identifier: MIT
#ifndef CANDY_CLI_CONFIG_H
#define CANDY_CLI_CONFIG_H

#include <Poco/JSON/Object.h>
#include <map>
#include <string>

struct arguments {
    int parse(int argc, char *argv[]);
    Poco::JSON::Object json();

private:
    void parseFile(std::string cfgFile);
    std::map<std::string, std::string> fileToKvMap(const std::string &filename);

    std::string mode;
    std::string websocket;
    std::string password;
    bool noTimestamp = false;
    bool debug = false;
    std::string logDir;
    std::string logMaxSize = "10M";
    int logMaxBackups = 5;

    std::string dhcp;
    std::string sdwan;

    std::string name;
    std::string tun;
    bool strict = false;
    std::string stun;
    std::string localhost;
    int port = 0;
    int discovery = 0;
    int routeCost = 0;
    int mtu = 1400;
    int connections = 1;
};

int saveTunAddress(const std::string &name, const std::string &cidr);
std::string loadTunAddress(const std::string &name);
std::string virtualMac(const std::string &name);
std::string storageDirectory(std::string subdir = "");

#endif
