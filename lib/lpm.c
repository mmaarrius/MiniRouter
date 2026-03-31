#include "lpm.h"
#include "lib.h"

#include <stdlib.h>
#include <arpa/inet.h>

Node* create_node() {
    Node *node = calloc(1, sizeof(Node));
    node->left = NULL;
    node->right = NULL;
    node->table_entry_idx = -1;

    return node;
}

int get_prefix_len(uint32_t mask) {
    int len = 0;
    for (int i = 31; i >= 0; i--) {
        if ((mask >> i) & 1) {
            len++;
        } else {
            break;
        }
    }
    return len;
}

Node* create_rtable_tree(struct route_table_entry* rtable, int len) {
    Node *root = create_node();
    for (int i = 0; i < len; i++) {
        uint32_t mask = ntohl(rtable[i].mask);
        uint32_t prefix = ntohl(rtable[i].prefix) & mask;
        int prefix_len = get_prefix_len(mask);

        Node *curr = root;
        for (int j = 0; j < prefix_len; j++) {
            uint8_t bit = (prefix >> (31 - j)) & 1;
            if (bit == 0) {
                if (curr->left == NULL) {
                    curr->left = create_node();
                }
                curr = curr->left;
            } else {
                if (curr->right == NULL) {
                    curr->right = create_node();
                }
                curr = curr->right;
            }
        }
        curr->table_entry_idx = i;

    }
    return root;
}

struct route_table_entry* find_route(Node *root, uint32_t dest_ip, struct route_table_entry *table) {
    Node *curr = root;
    dest_ip = ntohl(dest_ip);
    int last_idx = -1;

    for (int i = 0; i < 32; i++) {
        if (curr->table_entry_idx != -1) {
            last_idx = curr->table_entry_idx;
        }
        uint8_t bit = (dest_ip >> (31 - i)) & 1;
        if (bit == 0) {
            if (curr->left == NULL) break;
            curr = curr->left;
        } else {
            if (curr->right == NULL) break;
            curr = curr->right;
        }
    }

    if (curr->table_entry_idx != -1) {
        last_idx = curr->table_entry_idx;
    }

    if (last_idx == -1) return NULL;
    return &table[last_idx];
}