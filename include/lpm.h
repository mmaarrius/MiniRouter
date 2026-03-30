#ifndef _LPM_H_
#define _LPM_H_

#include <stdint.h>
#include "lib.h"

typedef struct Node {
    uint8_t bit;
    int table_entry_idx;
    struct Node *right;
    struct Node *left;
} Node;

Node* create_rtable_tree(struct route_table_entry* rtable, int len);

/* Return the index from the routing table using LPM */
struct route_table_entry* find_route(Node *root, uint32_t dest_ip, struct route_table_entry* table);

#endif