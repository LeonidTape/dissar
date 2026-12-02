
#pragma once
struct IconRect { float x, y, w, h; };
struct Icon { float vw, vh; int count; const IconRect* rects; };

static const IconRect ICON_CLOSE_BUTTON_R[] = {
    {0.0f, 16.667f, 3.333f, 3.333f},
    {16.667f, 16.667f, 3.333f, 3.333f},
    {3.333f, 13.333f, 3.334f, 3.334f},
    {13.333f, 13.333f, 3.334f, 3.334f},
    {10.0f, 10.0f, 3.333f, 3.333f},
    {6.667f, 6.667f, 3.333f, 3.333f},
    {3.333f, 3.333f, 3.334f, 3.334f},
    {13.333f, 3.333f, 3.334f, 3.334f},
    {0.0f, 0.0f, 3.333f, 3.333f},
    {16.667f, 0.0f, 3.333f, 3.333f},
};
static const Icon ICON_CLOSE_BUTTON = { 20.0f, 20.0f, 10, ICON_CLOSE_BUTTON_R };

static const IconRect ICON_COLLAPSE_BUTTON_R[] = {
    {0.0f, 0.0f, 20.0f, 5.0f},
};
static const Icon ICON_COLLAPSE_BUTTON = { 20.0f, 5.0f, 1, ICON_COLLAPSE_BUTTON_R };

static const IconRect ICON_MENU_R[] = {
    {3.0f, 16.0f, 18.0f, 2.0f},
    {3.0f, 11.0f, 18.0f, 2.0f},
    {3.0f, 6.0f, 18.0f, 2.0f},
};
static const Icon ICON_MENU = { 24.0f, 24.0f, 3, ICON_MENU_R };

static const IconRect ICON_STORAGE_R[] = {
    {9.375f, 43.75f, 31.25f, 6.25f},
    {9.375f, 31.25f, 31.25f, 6.25f},
    {9.375f, 18.75f, 31.25f, 6.25f},
    {9.375f, 0.0f, 31.25f, 3.125f},
    {40.625f, 40.625f, 6.25f, 6.25f},
    {40.625f, 28.125f, 6.25f, 6.25f},
    {40.625f, 15.625f, 6.25f, 6.25f},
    {3.125f, 40.625f, 6.25f, 6.25f},
    {3.125f, 28.125f, 6.25f, 6.25f},
    {3.125f, 15.625f, 6.25f, 6.25f},
    {0.0f, 37.5f, 3.125f, 3.125f},
    {0.0f, 25.0f, 3.125f, 3.125f},
    {0.0f, 12.5f, 3.125f, 3.125f},
    {46.875f, 37.5f, 3.125f, 3.125f},
    {46.875f, 25.0f, 3.125f, 3.125f},
    {46.875f, 12.5f, 3.125f, 3.125f},
    {46.875f, 6.25f, 3.125f, 3.125f},
    {43.75f, 3.125f, 3.125f, 3.125f},
    {0.0f, 6.25f, 3.125f, 3.125f},
    {3.125f, 3.125f, 3.125f, 3.125f},
};
static const Icon ICON_STORAGE = { 50.0f, 50.0f, 20, ICON_STORAGE_R };

static const IconRect ICON_DANGEROUS_R[] = {
    {6.0f, 20.0f, 12.0f, 2.0f},
    {6.0f, 2.0f, 12.0f, 2.0f},
    {18.0f, 4.0f, 2.0f, 2.0f},
    {4.0f, 4.0f, 2.0f, 2.0f},
    {4.0f, 18.0f, 2.0f, 2.0f},
    {18.0f, 18.0f, 2.0f, 2.0f},
    {2.0f, 6.0f, 2.0f, 12.0f},
    {20.0f, 6.0f, 2.0f, 12.0f},
    {7.0f, 7.0f, 2.0f, 2.0f},
    {9.0f, 9.0f, 2.0f, 2.0f},
    {15.0f, 7.0f, 2.0f, 2.0f},
    {13.0f, 9.0f, 2.0f, 2.0f},
    {7.0f, 15.0f, 2.0f, 2.0f},
    {9.0f, 13.0f, 6.0f, 2.0f},
    {15.0f, 15.0f, 2.0f, 2.0f},
};
static const Icon ICON_DANGEROUS = { 24.0f, 24.0f, 15, ICON_DANGEROUS_R };

static const IconRect ICON_DANGEROUS_ALERT_R[] = {
    {4.0f, 2.0f, 16.0f, 2.0f},
    {4.0f, 20.0f, 16.0f, 2.0f},
    {20.0f, 4.0f, 2.0f, 16.0f},
    {2.0f, 4.0f, 2.0f, 16.0f},
    {11.0f, 6.0f, 2.0f, 8.0f},
    {11.0f, 16.0f, 2.0f, 2.0f},
};
static const Icon ICON_DANGEROUS_ALERT = { 24.0f, 24.0f, 6, ICON_DANGEROUS_ALERT_R };

static const IconRect ICON_EXPAND_BUTTON_R[] = {
    {0.0f, 0.0f, 20.0f, 3.333f},
    {0.0f, 16.667f, 20.0f, 3.333f},
    {0.0f, 3.333f, 3.333f, 13.334f},
    {16.667f, 3.333f, 3.333f, 13.334f},
};
static const Icon ICON_EXPAND_BUTTON = { 20.0f, 20.0f, 4, ICON_EXPAND_BUTTON_R };

static const IconRect ICON_ROBOT_R[] = {
    {5.0f, 7.0f, 14.0f, 2.0f},
    {5.0f, 19.0f, 14.0f, 2.0f},
    {3.0f, 9.0f, 2.0f, 10.0f},
    {19.0f, 9.0f, 2.0f, 10.0f},
    {1.0f, 13.0f, 2.0f, 2.0f},
    {21.0f, 13.0f, 2.0f, 2.0f},
    {11.0f, 5.0f, 2.0f, 2.0f},
    {7.0f, 3.0f, 4.0f, 2.0f},
    {8.0f, 12.0f, 2.0f, 4.0f},
    {14.0f, 12.0f, 2.0f, 4.0f},
};
static const Icon ICON_ROBOT = { 24.0f, 24.0f, 10, ICON_ROBOT_R };

static const IconRect ICON_SAFE_R[] = {
    {6.0f, 20.0f, 12.0f, 2.0f},
    {6.0f, 2.0f, 12.0f, 2.0f},
    {18.0f, 4.0f, 2.0f, 2.0f},
    {4.0f, 4.0f, 2.0f, 2.0f},
    {4.0f, 18.0f, 2.0f, 2.0f},
    {18.0f, 18.0f, 2.0f, 2.0f},
    {2.0f, 6.0f, 2.0f, 12.0f},
    {20.0f, 6.0f, 2.0f, 12.0f},
    {7.0f, 13.0f, 2.0f, 2.0f},
    {9.0f, 15.0f, 6.0f, 2.0f},
    {15.0f, 13.0f, 2.0f, 2.0f},
    {8.0f, 8.0f, 2.0f, 2.0f},
    {14.0f, 8.0f, 2.0f, 2.0f},
};
static const Icon ICON_SAFE = { 24.0f, 24.0f, 13, ICON_SAFE_R };

static const IconRect ICON_SQUARE_ALERT_R[] = {
    {4.0f, 2.0f, 16.0f, 2.0f},
    {4.0f, 20.0f, 16.0f, 2.0f},
    {20.0f, 4.0f, 2.0f, 16.0f},
    {2.0f, 4.0f, 2.0f, 16.0f},
    {11.0f, 6.0f, 2.0f, 8.0f},
    {11.0f, 16.0f, 2.0f, 2.0f},
};
static const Icon ICON_SQUARE_ALERT = { 24.0f, 24.0f, 6, ICON_SQUARE_ALERT_R };

static const IconRect ICON_SUSPICIOUS_R[] = {
    {6.0f, 20.0f, 12.0f, 2.0f},
    {6.0f, 2.0f, 12.0f, 2.0f},
    {18.0f, 4.0f, 2.0f, 2.0f},
    {4.0f, 4.0f, 2.0f, 2.0f},
    {4.0f, 18.0f, 2.0f, 2.0f},
    {18.0f, 18.0f, 2.0f, 2.0f},
    {2.0f, 6.0f, 2.0f, 12.0f},
    {20.0f, 6.0f, 2.0f, 12.0f},
    {7.0f, 8.0f, 3.0f, 2.0f},
    {14.0f, 8.0f, 3.0f, 2.0f},
    {7.0f, 14.0f, 10.0f, 2.0f},
};
static const Icon ICON_SUSPICIOUS = { 24.0f, 24.0f, 11, ICON_SUSPICIOUS_R };

static const IconRect ICON_WARNING_R[] = {
    {2.0f, 10.0f, 2.0f, 2.0f},
    {2.0f, 12.0f, 2.0f, 2.0f},
    {20.0f, 10.0f, 2.0f, 2.0f},
    {20.0f, 12.0f, 2.0f, 2.0f},
    {4.0f, 8.0f, 2.0f, 2.0f},
    {4.0f, 14.0f, 2.0f, 2.0f},
    {18.0f, 8.0f, 2.0f, 2.0f},
    {18.0f, 14.0f, 2.0f, 2.0f},
    {6.0f, 6.0f, 2.0f, 2.0f},
    {6.0f, 16.0f, 2.0f, 2.0f},
    {16.0f, 6.0f, 2.0f, 2.0f},
    {16.0f, 16.0f, 2.0f, 2.0f},
    {8.0f, 4.0f, 2.0f, 2.0f},
    {8.0f, 18.0f, 2.0f, 2.0f},
    {14.0f, 4.0f, 2.0f, 2.0f},
    {14.0f, 18.0f, 2.0f, 2.0f},
    {10.0f, 2.0f, 2.0f, 2.0f},
    {10.0f, 20.0f, 2.0f, 2.0f},
    {12.0f, 2.0f, 2.0f, 2.0f},
    {12.0f, 20.0f, 2.0f, 2.0f},
    {11.0f, 15.0f, 2.0f, 2.0f},
    {11.0f, 7.0f, 2.0f, 6.0f},
};
static const Icon ICON_WARNING = { 24.0f, 24.0f, 22, ICON_WARNING_R };

