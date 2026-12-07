#include <curl/curl.h>

void fetch(CURL *curl) {
    curl_easy_setopt(curl, CURLOPT_URL, "https://api.example.com/");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
}
