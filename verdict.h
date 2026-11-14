#pragma once






#include <string>

struct VerdictInput {
    int score = 0;                 
    bool signed_ok = false;        
    int structural_points = 0;     
    bool packed_entry = false;     
    bool hidden_imports = false;   
    bool game_target = false;      
    bool memory_access = false;    
    bool overlay = false;          
    bool no_imports = false;       
    int embedded_pe = 0;           
    double max_data_entropy = 0.0; 
};

struct VerdictResult {
    std::string label;             
    std::string kind;              
    std::string note;              
};

inline VerdictResult decide_verdict(const VerdictInput& in) {
    
    if (in.score >= 15)
        return {"ВРЕДОНОСНЫЙ (высокий риск)", "malware", ""};

    
    if (in.game_target && in.memory_access)
        return {"ПОДОЗРИТЕЛЬНЫЙ: вероятный чит для игры", "cheat",
                "Признаки чтения/записи памяти игрового процесса; возможен бан аккаунта"};

    if (in.score >= 7)
        return {"ПОДОЗРИТЕЛЬНЫЙ (нужна ручная проверка)", "score", ""};

    
    const bool heavy_protection = in.structural_points >= 8;
    const bool hidden_code = in.packed_entry && in.hidden_imports;
    if (!in.signed_ok && (heavy_protection || hidden_code))
        return {"ПОДОЗРИТЕЛЬНЫЙ: защищён упаковщиком, поведение не извлечено", "protected",
                "Код скрыт защитой, поэтому вердикт по защите, а не по действиям программы"};

    
    
    if (!in.signed_ok && in.no_imports && (in.embedded_pe > 0 || in.max_data_entropy > 7.0))
        return {"ПОДОЗРИТЕЛЬНЫЙ: загрузчик без импортов, поведение не извлечено", "hidden_loader",
                "Функции Windows не объявлены в таблице импорта; внутри есть вложенный образ или зашифрованные данные"};

    
    if (in.game_target && in.overlay && !in.signed_ok)
        return {"ТРЕБУЕТ ПРОВЕРКИ: оверлей поверх игры", "overlay",
                "Рисует поверх окна игры; возможен чит, но доказательств мало"};

    
    if (!in.signed_ok && in.structural_points > 0)
        return {"ЧИСТЫЙ по признакам, но есть защита (проверен не полностью)", "clean_notes",
                "Баллов мало, однако часть кода скрыта; полной гарантии нет"};

    return {"ЧИСТЫЙ по статическим признакам", "clean", ""};
}
