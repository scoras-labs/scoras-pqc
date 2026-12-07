#include <curl/curl.h>

void fetch(CURL *curl) {
    curl_easy_setopt(curl, CURLOPT_URL, "https://api.example.com/");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
}
